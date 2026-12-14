package pkcs11

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 required for legacy PKCS#11 callers (CKM_SHA_1 / CKM_SHA1_RSA_PKCS)
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"hash"
	"math/big"
)

func newHash(h crypto.Hash) (hash.Hash, error) {
	switch h {
	case crypto.SHA1:
		return sha1.New(), nil //nolint:gosec
	case crypto.SHA256:
		return sha256.New(), nil
	case crypto.SHA384:
		return sha512.New384(), nil
	case crypto.SHA512:
		return sha512.New(), nil
	default:
		return nil, ErrMechanismInvalid
	}
}

type activeOp struct {
	mech   Mechanism
	obj    *Object
	hasher hash.Hash
	buf    []byte
}

func initSignOp(mech Mechanism, obj *Object) (*activeOp, error) {
	if obj.Signer == nil {
		return nil, ErrKeyFunctionNotPermitted
	}
	op := &activeOp{mech: mech, obj: obj}
	switch mech.Type {
	case MechRSAPKCS, MechRSAPKCSPSS, MechECDSA, MechEdDSA, MechMLDSA:
		// Raw / pre-hashed or full-message mechanisms accumulate into buf.
		return op, nil
	case MechSHA1RSAPKCS, MechSHA256RSAPKCS, MechSHA384RSAPKCS, MechSHA512RSAPKCS,
		MechSHA1RSAPKCSPSS, MechSHA256RSAPKCSPSS, MechSHA384RSAPKCSPSS, MechSHA512RSAPKCSPSS,
		MechECDSASHA1, MechECDSASHA256, MechECDSASHA384, MechECDSASHA512:
		h, ok := hashForMechanism(mech.Type)
		if !ok {
			return nil, ErrMechanismInvalid
		}
		hh, err := newHash(h)
		if err != nil {
			return nil, err
		}
		op.hasher = hh
		return op, nil
	default:
		return nil, ErrMechanismInvalid
	}
}

func (op *activeOp) update(part []byte) {
	if op.hasher != nil {
		op.hasher.Write(part)
	} else {
		op.buf = append(op.buf, part...)
	}
}

func (op *activeOp) finishSign() ([]byte, error) {
	signer := op.obj.Signer
	switch op.mech.Type {
	case MechRSAPKCS:
		// PKCS#11 CKM_RSA_PKCS passes DigestInfo (or raw bytes for hash=0).
		h, digest, ok := stripDigestInfo(op.buf)
		if ok {
			return signer.Sign(rand.Reader, digest, h)
		}
		return signer.Sign(rand.Reader, op.buf, crypto.Hash(0))

	case MechSHA1RSAPKCS, MechSHA256RSAPKCS, MechSHA384RSAPKCS, MechSHA512RSAPKCS:
		h, _ := hashForMechanism(op.mech.Type)
		return signer.Sign(rand.Reader, op.hasher.Sum(nil), h)

	case MechRSAPKCSPSS, MechSHA1RSAPKCSPSS, MechSHA256RSAPKCSPSS, MechSHA384RSAPKCSPSS, MechSHA512RSAPKCSPSS:
		pssOpts, err := pssOptions(op.mech)
		if err != nil {
			return nil, err
		}
		digest := op.buf
		if op.hasher != nil {
			digest = op.hasher.Sum(nil)
		}
		return signer.Sign(rand.Reader, digest, pssOpts)

	case MechECDSA:
		h := ecdsaHashForDigest(op.buf, signer.Public())
		derSig, err := signer.Sign(rand.Reader, op.buf, h)
		if err != nil {
			return nil, err
		}
		return derECDSAToPKCS11(derSig, signer.Public())

	case MechECDSASHA1, MechECDSASHA256, MechECDSASHA384, MechECDSASHA512:
		h, _ := hashForMechanism(op.mech.Type)
		derSig, err := signer.Sign(rand.Reader, op.hasher.Sum(nil), h)
		if err != nil {
			return nil, err
		}
		return derECDSAToPKCS11(derSig, signer.Public())

	case MechEdDSA:
		return signer.Sign(rand.Reader, op.buf, crypto.Hash(0))

	case MechMLDSA:
		var ctxBytes []byte
		if p, ok := op.mech.Parameter.(*SignAdditionalContext); ok && p != nil {
			ctxBytes = p.Context
		}
		if cs, ok := signer.(ContextSigner); ok {
			return cs.SignWithContext(op.buf, ctxBytes)
		}
		return signer.Sign(rand.Reader, op.buf, crypto.Hash(0))

	default:
		return nil, ErrMechanismInvalid
	}
}

func initVerifyOp(mech Mechanism, obj *Object) (*activeOp, error) {
	if mech.Type == MechMLDSA {
		if len(obj.MLDSAPubKey) == 0 {
			if _, ok := obj.PublicKey.(*mldsa.PublicKey); !ok {
				return nil, ErrKeyFunctionNotPermitted
			}
		}
		return &activeOp{mech: mech, obj: obj}, nil
	}
	if obj.PublicKey == nil {
		return nil, ErrKeyFunctionNotPermitted
	}
	op := &activeOp{mech: mech, obj: obj}
	switch mech.Type {
	case MechRSAPKCS, MechRSAPKCSPSS, MechECDSA, MechEdDSA:
		return op, nil
	case MechSHA1RSAPKCS, MechSHA256RSAPKCS, MechSHA384RSAPKCS, MechSHA512RSAPKCS,
		MechSHA1RSAPKCSPSS, MechSHA256RSAPKCSPSS, MechSHA384RSAPKCSPSS, MechSHA512RSAPKCSPSS,
		MechECDSASHA1, MechECDSASHA256, MechECDSASHA384, MechECDSASHA512:
		h, ok := hashForMechanism(mech.Type)
		if !ok {
			return nil, ErrMechanismInvalid
		}
		hh, err := newHash(h)
		if err != nil {
			return nil, err
		}
		op.hasher = hh
		return op, nil
	default:
		return nil, ErrMechanismInvalid
	}
}

func (op *activeOp) finishVerify(sig []byte) error {
	if op.mech.Type == MechMLDSA {
		pub, ok := op.obj.PublicKey.(*mldsa.PublicKey)
		if !ok || pub == nil {
			var params mldsa.Parameters
			switch op.obj.MLDSAParamSet {
			case ParamMLDSA44:
				params = mldsa.MLDSA44()
			case ParamMLDSA65:
				params = mldsa.MLDSA65()
			case ParamMLDSA87:
				params = mldsa.MLDSA87()
			default:
				return ErrKeyTypeInconsistent
			}
			var err error
			pub, err = mldsa.NewPublicKey(params, op.obj.MLDSAPubKey)
			if err != nil {
				return ErrKeyHandleInvalid
			}
		}
		var mopts *mldsa.Options
		if p, ok := op.mech.Parameter.(*SignAdditionalContext); ok && p != nil && len(p.Context) > 0 {
			mopts = &mldsa.Options{Context: string(p.Context)}
		}
		if err := mldsa.Verify(pub, op.buf, sig, mopts); err != nil {
			return ErrSignatureInvalid
		}
		return nil
	}
	switch pub := op.obj.PublicKey.(type) {
	case *rsa.PublicKey:
		switch op.mech.Type {
		case MechRSAPKCS:
			h, digest, ok := stripDigestInfo(op.buf)
			if !ok {
				return ErrDataInvalid
			}
			if err := rsa.VerifyPKCS1v15(pub, h, digest, sig); err != nil {
				return ErrSignatureInvalid
			}
			return nil
		case MechSHA1RSAPKCS, MechSHA256RSAPKCS, MechSHA384RSAPKCS, MechSHA512RSAPKCS:
			h, _ := hashForMechanism(op.mech.Type)
			if err := rsa.VerifyPKCS1v15(pub, h, op.hasher.Sum(nil), sig); err != nil {
				return ErrSignatureInvalid
			}
			return nil
		case MechRSAPKCSPSS, MechSHA1RSAPKCSPSS, MechSHA256RSAPKCSPSS, MechSHA384RSAPKCSPSS, MechSHA512RSAPKCSPSS:
			pssOpts, err := pssOptions(op.mech)
			if err != nil {
				return err
			}
			digest := op.buf
			if op.hasher != nil {
				digest = op.hasher.Sum(nil)
			}
			if err := rsa.VerifyPSS(pub, pssOpts.Hash, digest, sig, pssOpts); err != nil {
				return ErrSignatureInvalid
			}
			return nil
		}
		return ErrMechanismInvalid

	case *ecdsa.PublicKey:
		digest := op.buf
		if op.hasher != nil {
			digest = op.hasher.Sum(nil)
		}
		byteLen := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*byteLen {
			return ErrSignatureLenRange
		}
		r := new(big.Int).SetBytes(sig[:byteLen])
		s := new(big.Int).SetBytes(sig[byteLen:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return ErrSignatureInvalid
		}
		return nil

	case ed25519.PublicKey:
		if op.mech.Type != MechEdDSA {
			return ErrMechanismInvalid
		}
		if !ed25519.Verify(pub, op.buf, sig) {
			return ErrSignatureInvalid
		}
		return nil

	default:
		return ErrKeyTypeInconsistent
	}
}

func encryptWithObject(mech Mechanism, obj *Object, plaintext []byte) ([]byte, error) {
	pub, ok := obj.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, ErrKeyFunctionNotPermitted
	}
	switch mech.Type {
	case MechRSAPKCS:
		return rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext)
	case MechRSAPKCSOAEP:
		h, label, err := oaepOptions(mech)
		if err != nil {
			return nil, err
		}
		hh, err := newHash(h)
		if err != nil {
			return nil, err
		}
		return rsa.EncryptOAEP(hh, rand.Reader, pub, plaintext, label)
	default:
		return nil, ErrMechanismInvalid
	}
}

func decryptWithObject(mech Mechanism, obj *Object, ciphertext []byte) ([]byte, error) {
	if obj.Decrypter == nil {
		return nil, ErrKeyFunctionNotPermitted
	}
	switch mech.Type {
	case MechRSAPKCS:
		return obj.Decrypter.Decrypt(rand.Reader, ciphertext, nil)
	case MechRSAPKCSOAEP:
		h, label, err := oaepOptions(mech)
		if err != nil {
			return nil, err
		}
		return obj.Decrypter.Decrypt(rand.Reader, ciphertext, &rsa.OAEPOptions{Hash: h, Label: label})
	default:
		return nil, ErrMechanismInvalid
	}
}

func deriveECDH(mech Mechanism, obj *Object) ([]byte, error) {
	if mech.Type != MechECDH1Derive {
		return nil, ErrMechanismInvalid
	}
	if obj.ECDH == nil {
		return nil, ErrKeyFunctionNotPermitted
	}
	params, ok := mech.Parameter.(*ECDHParams)
	if !ok || params == nil || len(params.PublicData) == 0 {
		return nil, ErrMechanismParamInvalid
	}
	if params.KDF != 0 && params.KDF != KDFNull {
		return nil, ErrMechanismParamInvalid
	}
	peerPoint := params.PublicData
	// Unwrap DER OCTET STRING if caller passed an ASN.1-wrapped EC point.
	if len(peerPoint) > 2 && peerPoint[0] == 0x04 {
		var unwrapped []byte
		if rest, err := asn1.Unmarshal(peerPoint, &unwrapped); err == nil && len(rest) == 0 {
			if len(unwrapped) == 32 || len(unwrapped) == 65 || len(unwrapped) == 97 || len(unwrapped) == 133 {
				peerPoint = unwrapped
			}
		}
	}
	var curve ecdh.Curve
	switch len(peerPoint) {
	case 32:
		curve = ecdh.X25519()
	case 65:
		curve = ecdh.P256()
	case 97:
		curve = ecdh.P384()
	case 133:
		curve = ecdh.P521()
	default:
		return nil, ErrMechanismParamInvalid
	}
	remote, err := curve.NewPublicKey(peerPoint)
	if err != nil {
		return nil, ErrMechanismParamInvalid
	}
	return obj.ECDH.ECDH(remote)
}

func mlkemCiphertextSize(mech Mechanism, obj *Object) (int, error) {
	if mech.Type != MechMLKEM {
		return 0, ErrMechanismInvalid
	}
	if len(obj.MLKEMEncapKey) == 0 {
		return 0, ErrKeyFunctionNotPermitted
	}
	switch obj.MLKEMParamSet {
	case ParamMLKEM768:
		return mlkem.CiphertextSize768, nil
	case ParamMLKEM1024:
		return mlkem.CiphertextSize1024, nil
	default:
		return 0, ErrMechanismInvalid
	}
}

func encapsulateMLKEM(mech Mechanism, obj *Object) (ciphertext, sharedKey []byte, err error) {
	if mech.Type != MechMLKEM {
		return nil, nil, ErrMechanismInvalid
	}
	if len(obj.MLKEMEncapKey) == 0 {
		return nil, nil, ErrKeyFunctionNotPermitted
	}
	switch obj.MLKEMParamSet {
	case ParamMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(obj.MLKEMEncapKey)
		if err != nil {
			return nil, nil, ErrKeyHandleInvalid
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil
	case ParamMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(obj.MLKEMEncapKey)
		if err != nil {
			return nil, nil, ErrKeyHandleInvalid
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil
	default:
		return nil, nil, ErrMechanismInvalid
	}
}

func decapsulateMLKEM(mech Mechanism, obj *Object, ciphertext []byte) ([]byte, error) {
	if mech.Type != MechMLKEM {
		return nil, ErrMechanismInvalid
	}
	if obj.Decapsulator == nil {
		return nil, ErrKeyFunctionNotPermitted
	}
	ss, err := obj.Decapsulator.Decapsulate(ciphertext)
	if err != nil {
		return nil, ErrEncapsulatedKeyBad
	}
	return ss, nil
}

func pssOptions(mech Mechanism) (*rsa.PSSOptions, error) {
	h, hasHash := hashForMechanism(mech.Type)
	saltLen := rsa.PSSSaltLengthEqualsHash
	if p, ok := mech.Parameter.(*PSSParams); ok && p != nil {
		if ph, ok := hashForMechanism(p.HashAlg); ok {
			h = ph
			hasHash = true
		}
		if p.SaltLen > 0 {
			saltLen = int(p.SaltLen)
		}
	}
	if !hasHash {
		return nil, ErrMechanismParamInvalid
	}
	return &rsa.PSSOptions{Hash: h, SaltLength: saltLen}, nil
}

func oaepOptions(mech Mechanism) (crypto.Hash, []byte, error) {
	p, ok := mech.Parameter.(*OAEPParams)
	if !ok || p == nil {
		return crypto.SHA256, nil, nil
	}
	h, ok := hashForMechanism(p.HashAlg)
	if !ok {
		return 0, nil, ErrMechanismParamInvalid
	}
	return h, p.Label, nil
}

func derECDSAToPKCS11(der []byte, pub crypto.PublicKey) ([]byte, error) {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return der, nil
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil || rs.R == nil || rs.S == nil {
		return nil, ErrGeneralError
	}
	n := (ecPub.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*n)
	rs.R.FillBytes(out[:n])
	rs.S.FillBytes(out[n:])
	return out, nil
}

func ecdsaHashForDigest(digest []byte, pub crypto.PublicKey) crypto.Hash {
	switch len(digest) {
	case crypto.SHA1.Size():
		return crypto.SHA1
	case crypto.SHA256.Size():
		return crypto.SHA256
	case crypto.SHA384.Size():
		return crypto.SHA384
	case crypto.SHA512.Size():
		return crypto.SHA512
	}
	if ecPub, ok := pub.(*ecdsa.PublicKey); ok && ecPub.Curve != nil {
		switch ecPub.Curve.Params().BitSize {
		case 384:
			return crypto.SHA384
		case 521:
			return crypto.SHA512
		}
	}
	return crypto.SHA256
}

var digestInfoTable = []struct {
	hash   crypto.Hash
	prefix []byte
}{
	{crypto.SHA256, []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}},
	{crypto.SHA384, []byte{0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30}},
	{crypto.SHA512, []byte{0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40}},
	{crypto.SHA1, []byte{0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14}},
}

func stripDigestInfo(b []byte) (crypto.Hash, []byte, bool) {
	for _, entry := range digestInfoTable {
		if bytes.HasPrefix(b, entry.prefix) && len(b) == len(entry.prefix)+entry.hash.Size() {
			return entry.hash, b[len(entry.prefix):], true
		}
	}
	return 0, nil, false
}

// DefaultMechanisms returns the complete set of mechanisms supported by the
// pure-Go crypto engine. Backends can override this via [MechanismLister].
func DefaultMechanisms() []MechanismInfo {
	return []MechanismInfo{
		{Type: MechRSAKeyPairGen, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagGenerateKeyPair},
		{Type: MechRSAPKCS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify | MechFlagEncrypt | MechFlagDecrypt},
		{Type: MechRSAPKCSOAEP, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagEncrypt | MechFlagDecrypt},
		{Type: MechRSAPKCSPSS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA1RSAPKCS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA256RSAPKCS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA384RSAPKCS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA512RSAPKCS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA256RSAPKCSPSS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA384RSAPKCSPSS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA512RSAPKCSPSS, MinKeySize: 2048, MaxKeySize: 4096, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechECKeyPairGen, MinKeySize: 256, MaxKeySize: 521, Flags: MechFlagGenerateKeyPair | MechFlagECFP | MechFlagECNamedCurve | MechFlagECUncompress},
		{Type: MechECDSA, MinKeySize: 256, MaxKeySize: 521, Flags: MechFlagSign | MechFlagVerify | MechFlagECFP | MechFlagECNamedCurve | MechFlagECUncompress},
		{Type: MechECDSASHA256, MinKeySize: 256, MaxKeySize: 521, Flags: MechFlagSign | MechFlagVerify | MechFlagECFP | MechFlagECNamedCurve | MechFlagECUncompress},
		{Type: MechECDSASHA384, MinKeySize: 256, MaxKeySize: 521, Flags: MechFlagSign | MechFlagVerify | MechFlagECFP | MechFlagECNamedCurve | MechFlagECUncompress},
		{Type: MechECDSASHA512, MinKeySize: 256, MaxKeySize: 521, Flags: MechFlagSign | MechFlagVerify | MechFlagECFP | MechFlagECNamedCurve | MechFlagECUncompress},
		{Type: MechECDH1Derive, MinKeySize: 255, MaxKeySize: 521, Flags: MechFlagDerive | MechFlagECFP | MechFlagECNamedCurve | MechFlagECUncompress},
		{Type: MechECEdwardsKeyPairGen, MinKeySize: 255, MaxKeySize: 255, Flags: MechFlagGenerateKeyPair},
		{Type: MechECMontgomeryKeyPairGn, MinKeySize: 255, MaxKeySize: 255, Flags: MechFlagGenerateKeyPair},
		{Type: MechEdDSA, MinKeySize: 255, MaxKeySize: 255, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechMLKEMKeyPairGen, MinKeySize: 768, MaxKeySize: 1024, Flags: MechFlagGenerateKeyPair},
		{Type: MechMLKEM, MinKeySize: 768, MaxKeySize: 1024, Flags: MechFlagEncapsulate | MechFlagDecapsulate},
		{Type: MechMLDSAKeyPairGen, MinKeySize: 44, MaxKeySize: 87, Flags: MechFlagGenerateKeyPair},
		{Type: MechMLDSA, MinKeySize: 44, MaxKeySize: 87, Flags: MechFlagSign | MechFlagVerify},
		{Type: MechSHA1, Flags: MechFlagDigest},
		{Type: MechSHA256, Flags: MechFlagDigest},
		{Type: MechSHA384, Flags: MechFlagDigest},
		{Type: MechSHA512, Flags: MechFlagDigest},
	}
}
