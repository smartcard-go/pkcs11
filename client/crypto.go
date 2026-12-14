package client

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/smartcard-go/pkcs11"
	"github.com/smartcard-go/pkcs11/uri"
)

var (
	oidNamedCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidNamedCurveP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidNamedCurveP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidEd25519        = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidX25519         = asn1.ObjectIdentifier{1, 3, 101, 110}
)

var digestInfoPrefixes = map[crypto.Hash][]byte{
	crypto.SHA1:   {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14},
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

// Certificate parses an X.509 certificate from a CKO_CERTIFICATE handle.
func (s *Session) Certificate(h ObjectHandle) (*x509.Certificate, error) {
	der, err := s.GetAttribute(h, pkcs11.AttrValue)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// PublicKey reconstructs a standard Go [crypto.PublicKey] from a
// CKO_PUBLIC_KEY or CKO_CERTIFICATE handle.
//
// Supported key types: *rsa.PublicKey, *ecdsa.PublicKey (P-256/P-384/P-521),
// ed25519.PublicKey, *ecdh.PublicKey (X25519), *mldsa.PublicKey (44/65/87),
// *mlkem.EncapsulationKey768, and *mlkem.EncapsulationKey1024.
func (s *Session) PublicKey(h ObjectHandle) (crypto.PublicKey, error) {
	clsBytes, err := s.GetAttribute(h, pkcs11.AttrClass)
	if err != nil {
		return nil, err
	}
	clsVal, ok := pkcs11.DecodeUlong(clsBytes)
	if !ok {
		return nil, fmt.Errorf("pkcs11/client: invalid CKA_CLASS length %d", len(clsBytes))
	}
	if pkcs11.ObjectClass(clsVal) == pkcs11.ClassCertificate {
		cert, err := s.Certificate(h)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	}

	ktBytes, err := s.GetAttribute(h, pkcs11.AttrKeyType)
	if err != nil {
		return nil, err
	}
	ktVal, ok := pkcs11.DecodeUlong(ktBytes)
	if !ok {
		return nil, fmt.Errorf("pkcs11/client: invalid CKA_KEY_TYPE length %d", len(ktBytes))
	}

	switch pkcs11.KeyType(ktVal) {
	case pkcs11.KeyRSA:
		attrs, err := s.GetAttributes(h, pkcs11.AttrModulus, pkcs11.AttrPublicExponent)
		if err != nil {
			return nil, err
		}
		e := new(big.Int).SetBytes(attrs[1].Value)
		if !e.IsInt64() {
			return nil, errors.New("pkcs11/client: RSA public exponent overflows int")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(attrs[0].Value),
			E: int(e.Int64()),
		}, nil

	case pkcs11.KeyEC:
		attrs, err := s.GetAttributes(h, pkcs11.AttrECParams, pkcs11.AttrECPoint)
		if err != nil {
			return nil, err
		}
		curve, ecdhCurve, err := curveFromECParams(attrs[0].Value)
		if err != nil {
			return nil, err
		}
		point, err := decodeECPoint(attrs[1].Value)
		if err != nil {
			return nil, err
		}
		ecdhPub, err := ecdhCurve.NewPublicKey(point)
		if err != nil {
			return nil, fmt.Errorf("pkcs11/client: invalid EC point: %w", err)
		}
		raw := ecdhPub.Bytes()
		coordLen := (len(raw) - 1) / 2
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(raw[1 : 1+coordLen]),
			Y:     new(big.Int).SetBytes(raw[1+coordLen:]),
		}, nil

	case pkcs11.KeyECEdwards:
		attrs, err := s.GetAttributes(h, pkcs11.AttrECParams, pkcs11.AttrECPoint)
		if err != nil {
			return nil, err
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(attrs[0].Value, &oid); err != nil || !oid.Equal(oidEd25519) {
			return nil, fmt.Errorf("pkcs11/client: unsupported Edwards curve %x", attrs[0].Value)
		}
		pt, err := decodeECPoint(attrs[1].Value)
		if err != nil {
			return nil, err
		}
		if len(pt) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("pkcs11/client: invalid Ed25519 key size %d", len(pt))
		}
		return ed25519.PublicKey(pt), nil

	case pkcs11.KeyECMontgomery:
		attrs, err := s.GetAttributes(h, pkcs11.AttrECParams, pkcs11.AttrECPoint)
		if err != nil {
			return nil, err
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(attrs[0].Value, &oid); err != nil || !oid.Equal(oidX25519) {
			return nil, fmt.Errorf("pkcs11/client: unsupported Montgomery curve %x", attrs[0].Value)
		}
		pt, err := decodeECPoint(attrs[1].Value)
		if err != nil {
			return nil, err
		}
		return ecdh.X25519().NewPublicKey(pt)

	case pkcs11.KeyMLDSA:
		attrs, err := s.GetAttributes(h, pkcs11.AttrParameterSet, pkcs11.AttrValue)
		if err != nil {
			return nil, err
		}
		psVal, ok := pkcs11.DecodeUlong(attrs[0].Value)
		if !ok {
			return nil, errors.New("pkcs11/client: invalid ML-DSA CKA_PARAMETER_SET")
		}
		var params mldsa.Parameters
		switch pkcs11.ParameterSet(psVal) {
		case pkcs11.ParamMLDSA44:
			params = mldsa.MLDSA44()
		case pkcs11.ParamMLDSA65:
			params = mldsa.MLDSA65()
		case pkcs11.ParamMLDSA87:
			params = mldsa.MLDSA87()
		default:
			return nil, fmt.Errorf("pkcs11/client: unsupported ML-DSA parameter set %d", psVal)
		}
		return mldsa.NewPublicKey(params, attrs[1].Value)

	case pkcs11.KeyMLKEM:
		attrs, err := s.GetAttributes(h, pkcs11.AttrParameterSet, pkcs11.AttrValue)
		if err != nil {
			return nil, err
		}
		psVal, ok := pkcs11.DecodeUlong(attrs[0].Value)
		if !ok {
			return nil, errors.New("pkcs11/client: invalid ML-KEM CKA_PARAMETER_SET")
		}
		switch pkcs11.ParameterSet(psVal) {
		case pkcs11.ParamMLKEM768:
			return mlkem.NewEncapsulationKey768(attrs[1].Value)
		case pkcs11.ParamMLKEM1024:
			return mlkem.NewEncapsulationKey1024(attrs[1].Value)
		default:
			return nil, fmt.Errorf("pkcs11/client: unsupported ML-KEM parameter set %d", psVal)
		}

	default:
		return nil, fmt.Errorf("pkcs11/client: unsupported CKA_KEY_TYPE 0x%x", ktVal)
	}
}

// KeyOption configures [Signer] or [Decrypter] adapters.
type KeyOption func(*keyConfig)

type keyConfig struct {
	contextPIN []byte
}

// WithContextPIN supplies a PIN for keys marked CKA_ALWAYS_AUTHENTICATE so
// C_Login(CKU_CONTEXT_SPECIFIC) is performed right before each signing or
// decryption operation.
func WithContextPIN(pin []byte) KeyOption {
	return func(c *keyConfig) {
		c.contextPIN = bytes.Clone(pin)
	}
}

// Signer adapts a PKCS#11 private key handle to [crypto.Signer] (supporting
// RSA PKCS#1 v1.5, RSA-PSS, ECDSA, Ed25519, and ML-DSA with optional FIPS 204
// context via [*mldsa.Options]).
type Signer struct {
	sess   *Session
	priv   ObjectHandle
	pub    crypto.PublicKey
	ctxPIN []byte
}

var _ crypto.Signer = (*Signer)(nil)

// Signer creates a [crypto.Signer] backed by privHandle. If pubHandle is 0,
// the public key is resolved by matching CKA_ID (public key or certificate) on
// the session.
func (s *Session) Signer(pubHandle, privHandle ObjectHandle, opts ...KeyOption) (*Signer, error) {
	pub, err := s.resolvePublicKey(pubHandle, privHandle)
	if err != nil {
		return nil, err
	}
	var cfg keyConfig
	for _, o := range opts {
		o(&cfg)
	}
	return &Signer{
		sess:   s,
		priv:   privHandle,
		pub:    pub,
		ctxPIN: cfg.contextPIN,
	}, nil
}

// Public implements [crypto.Signer].
func (sg *Signer) Public() crypto.PublicKey { return sg.pub }

// Sign implements [crypto.Signer].
func (sg *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	switch sg.pub.(type) {
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok && pss != nil {
			hMech, mgf, err := hashAndMGF(pss.Hash)
			if err != nil {
				return nil, err
			}
			saltLen := pss.SaltLength
			if saltLen == rsa.PSSSaltLengthAuto || saltLen == rsa.PSSSaltLengthEqualsHash {
				saltLen = pss.Hash.Size()
			}
			return sg.sess.signWithContextPIN(pkcs11.Mechanism{
				Type: pkcs11.MechRSAPKCSPSS,
				Parameter: &pkcs11.PSSParams{
					HashAlg: hMech,
					MGF:     mgf,
					SaltLen: uint64(saltLen),
				},
			}, sg.priv, digest, sg.ctxPIN)
		}
		var hashAlg crypto.Hash
		if opts != nil {
			hashAlg = opts.HashFunc()
		}
		payload := digest
		if hashAlg != 0 {
			prefix, ok := digestInfoPrefixes[hashAlg]
			if !ok {
				return nil, fmt.Errorf("pkcs11/client: unsupported RSA hash %v", hashAlg)
			}
			if len(digest) != hashAlg.Size() {
				return nil, fmt.Errorf("pkcs11/client: digest length %d != %d", len(digest), hashAlg.Size())
			}
			payload = make([]byte, len(prefix)+len(digest))
			copy(payload, prefix)
			copy(payload[len(prefix):], digest)
		}
		return sg.sess.signWithContextPIN(pkcs11.Mechanism{Type: pkcs11.MechRSAPKCS}, sg.priv, payload, sg.ctxPIN)

	case *ecdsa.PublicKey:
		rawSig, err := sg.sess.signWithContextPIN(pkcs11.Mechanism{Type: pkcs11.MechECDSA}, sg.priv, digest, sg.ctxPIN)
		if err != nil {
			return nil, err
		}
		if len(rawSig) == 0 || len(rawSig)%2 != 0 {
			return nil, fmt.Errorf("pkcs11/client: unexpected ECDSA raw signature length %d", len(rawSig))
		}
		half := len(rawSig) / 2
		return asn1.Marshal(struct{ R, S *big.Int }{
			R: new(big.Int).SetBytes(rawSig[:half]),
			S: new(big.Int).SetBytes(rawSig[half:]),
		})

	case ed25519.PublicKey:
		if opts != nil && opts.HashFunc() != 0 {
			return nil, errors.New("pkcs11/client: Ed25519 requires HashFunc() == 0")
		}
		return sg.sess.signWithContextPIN(pkcs11.Mechanism{Type: pkcs11.MechEdDSA}, sg.priv, digest, sg.ctxPIN)

	case *mldsa.PublicKey:
		mech := pkcs11.Mechanism{Type: pkcs11.MechMLDSA}
		if mopts, ok := opts.(*mldsa.Options); ok && mopts != nil && len(mopts.Context) > 0 {
			mech.Parameter = &pkcs11.SignAdditionalContext{
				Context: []byte(mopts.Context),
			}
		}
		return sg.sess.signWithContextPIN(mech, sg.priv, digest, sg.ctxPIN)

	default:
		return nil, fmt.Errorf("pkcs11/client: signing not supported for %T", sg.pub)
	}
}

// Decrypter adapts a PKCS#11 RSA private key handle to [crypto.Decrypter].
type Decrypter struct {
	sess   *Session
	priv   ObjectHandle
	pub    crypto.PublicKey
	ctxPIN []byte
}

var _ crypto.Decrypter = (*Decrypter)(nil)

// Decrypter creates a [crypto.Decrypter] backed by privHandle.
func (s *Session) Decrypter(pubHandle, privHandle ObjectHandle, opts ...KeyOption) (*Decrypter, error) {
	pub, err := s.resolvePublicKey(pubHandle, privHandle)
	if err != nil {
		return nil, err
	}
	var cfg keyConfig
	for _, o := range opts {
		o(&cfg)
	}
	return &Decrypter{
		sess:   s,
		priv:   privHandle,
		pub:    pub,
		ctxPIN: cfg.contextPIN,
	}, nil
}

// Public implements [crypto.Decrypter].
func (d *Decrypter) Public() crypto.PublicKey { return d.pub }

// Decrypt implements [crypto.Decrypter] for RSA PKCS#1 v1.5 and RSA-OAEP.
func (d *Decrypter) Decrypt(_ io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	if oaep, ok := opts.(*rsa.OAEPOptions); ok && oaep != nil {
		hAlg := oaep.Hash
		if hAlg == 0 {
			hAlg = crypto.SHA256
		}
		hMech, mgf, err := hashAndMGF(hAlg)
		if err != nil {
			return nil, err
		}
		var source uint64
		if len(oaep.Label) > 0 {
			source = 1 // CKZ_DATA_SPECIFIED
		}
		return d.sess.decryptWithContextPIN(pkcs11.Mechanism{
			Type: pkcs11.MechRSAPKCSOAEP,
			Parameter: &pkcs11.OAEPParams{
				HashAlg: hMech,
				MGF:     mgf,
				Source:  source,
				Label:   oaep.Label,
			},
		}, d.priv, msg, d.ctxPIN)
	}
	return d.sess.decryptWithContextPIN(pkcs11.Mechanism{Type: pkcs11.MechRSAPKCS}, d.priv, msg, d.ctxPIN)
}

// ECDH performs CKM_ECDH1_DERIVE (CKD_NULL) using privHandle and peerPublic
// (uncompressed SEC1 point for P-256/P-384/P-521 or 32-byte key for X25519),
// extracts the derived shared secret, and destroys the temporary secret handle.
func (s *Session) ECDH(privHandle ObjectHandle, peerPublic []byte) ([]byte, error) {
	hSecret, err := s.DeriveKey(
		pkcs11.Mechanism{
			Type: pkcs11.MechECDH1Derive,
			Parameter: &pkcs11.ECDHParams{
				KDF:        pkcs11.KDFNull,
				PublicData: peerPublic,
			},
		},
		privHandle,
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.DestroyObject(hSecret) }()
	return s.GetAttribute(hSecret, pkcs11.AttrValue)
}

// EncapsulateMLKEM calls PKCS#11 v3.2 C_EncapsulateKey with CKM_ML_KEM,
// extracts the shared secret, and destroys the temporary secret object.
func (s *Session) EncapsulateMLKEM(pubHandle ObjectHandle) (ciphertext, sharedSecret []byte, err error) {
	ct, hSecret, err := s.EncapsulateKey(
		pkcs11.Mechanism{Type: pkcs11.MechMLKEM},
		pubHandle,
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = s.DestroyObject(hSecret) }()
	ss, err := s.GetAttribute(hSecret, pkcs11.AttrValue)
	if err != nil {
		return nil, nil, err
	}
	return ct, ss, nil
}

// DecapsulateMLKEM calls PKCS#11 v3.2 C_DecapsulateKey with CKM_ML_KEM,
// extracts the shared secret, and destroys the temporary secret object.
func (s *Session) DecapsulateMLKEM(privHandle ObjectHandle, ciphertext []byte) ([]byte, error) {
	hSecret, err := s.DecapsulateKey(
		pkcs11.Mechanism{Type: pkcs11.MechMLKEM},
		privHandle,
		ciphertext,
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.DestroyObject(hSecret) }()
	return s.GetAttribute(hSecret, pkcs11.AttrValue)
}

// URIResult holds an open session and matching object handles returned by
// [Module.FindByURI] or [OpenURI].
type URIResult struct {
	Module    *Module
	Session   *Session
	SlotID    uint64
	TokenInfo pkcs11.TokenInfo
	Handles   []ObjectHandle
	ownsMod   bool
}

// Close closes the session (and the module if opened by [OpenURI]).
func (r *URIResult) Close() error {
	var firstErr error
	if r.Session != nil {
		if err := r.Session.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.Session = nil
	}
	if r.ownsMod && r.Module != nil {
		if err := r.Module.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.Module = nil
	}
	return firstErr
}

// OpenURI parses rawURI, opens the module specified by its module-path query
// attribute (or fallbackModulePath if omitted), locates the matching token,
// logs in if pin-value/pin-source is present, and returns matching handles.
func OpenURI(rawURI, fallbackModulePath string) (*URIResult, error) {
	u, err := uri.Parse(rawURI)
	if err != nil {
		return nil, err
	}
	modPath := u.ModulePath
	if modPath == "" {
		modPath = fallbackModulePath
	}
	if modPath == "" {
		return nil, errors.New("pkcs11/client: URI does not specify module-path and no fallback module path was provided")
	}
	mod, err := Open(modPath)
	if err != nil {
		return nil, err
	}
	res, err := mod.FindByURI(u)
	if err != nil {
		_ = mod.Close()
		return nil, err
	}
	res.ownsMod = true
	return res, nil
}

// FindByURI finds the first slot/token matching u, opens a session, logs in if
// u specifies a PIN (pin-value or file: pin-source), and searches for matching
// objects.
func (m *Module) FindByURI(u *uri.URI) (*URIResult, error) {
	if u == nil {
		return nil, errors.New("pkcs11/client: nil URI")
	}
	libInfo, err := m.Info()
	if err != nil {
		return nil, err
	}
	if !u.MatchLibrary(libInfo) {
		return nil, errors.New("pkcs11/client: module library info does not match URI")
	}

	slots, err := m.Slots(true)
	if err != nil {
		return nil, err
	}

	pin, hasPIN, err := u.ResolvePIN()
	if err != nil {
		return nil, err
	}
	defer clear(pin)

	tmpl := u.ObjectTemplate()
	for _, slotID := range slots {
		sInfo, err := m.SlotInfo(slotID)
		if err != nil || !u.MatchSlot(slotID, sInfo) {
			continue
		}
		tInfo, err := m.TokenInfo(slotID)
		if err != nil || !u.MatchToken(tInfo) {
			continue
		}
		sess, err := m.OpenSession(slotID, pkcs11.SessionSerialSession)
		if err != nil {
			return nil, err
		}
		if hasPIN {
			if err := sess.Login(pkcs11.UserNormal, pin); err != nil && !errors.Is(err, pkcs11.ErrUserAlreadyLoggedIn) {
				_ = sess.Close()
				return nil, err
			}
		}
		handles, err := sess.FindObjects(tmpl...)
		if err != nil {
			_ = sess.Close()
			return nil, err
		}
		if len(handles) == 0 && len(tmpl) > 0 {
			_ = sess.Close()
			continue
		}
		return &URIResult{
			Module:    m,
			Session:   sess,
			SlotID:    slotID,
			TokenInfo: tInfo,
			Handles:   handles,
		}, nil
	}
	return nil, fmt.Errorf("pkcs11/client: no matching token/object for %s", u.Redacted())
}

func (s *Session) resolvePublicKey(pubHandle, privHandle ObjectHandle) (crypto.PublicKey, error) {
	if pubHandle != 0 {
		return s.PublicKey(pubHandle)
	}
	id, err := s.GetAttribute(privHandle, pkcs11.AttrID)
	if err != nil || len(id) == 0 {
		return nil, errors.New("pkcs11/client: cannot resolve public key without pubHandle or private key CKA_ID")
	}
	for _, cls := range []pkcs11.ObjectClass{pkcs11.ClassPublicKey, pkcs11.ClassCertificate} {
		handles, err := s.FindObjects(
			pkcs11.AttrUlong(pkcs11.AttrClass, uint64(cls)),
			pkcs11.AttrBytes(pkcs11.AttrID, id),
		)
		if err == nil && len(handles) > 0 {
			return s.PublicKey(handles[0])
		}
	}
	return nil, fmt.Errorf("pkcs11/client: no public key or certificate found for CKA_ID %x", id)
}

func curveFromECParams(der []byte) (elliptic.Curve, ecdh.Curve, error) {
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(der, &oid); err != nil {
		return nil, nil, fmt.Errorf("pkcs11/client: parse CKA_EC_PARAMS: %w", err)
	}
	switch {
	case oid.Equal(oidNamedCurveP256):
		return elliptic.P256(), ecdh.P256(), nil
	case oid.Equal(oidNamedCurveP384):
		return elliptic.P384(), ecdh.P384(), nil
	case oid.Equal(oidNamedCurveP521):
		return elliptic.P521(), ecdh.P521(), nil
	default:
		return nil, nil, fmt.Errorf("pkcs11/client: unsupported EC curve OID %s", oid)
	}
}

func decodeECPoint(raw []byte) ([]byte, error) {
	var unwrapped []byte
	if rest, err := asn1.Unmarshal(raw, &unwrapped); err == nil && len(rest) == 0 && len(unwrapped) > 0 {
		return unwrapped, nil
	}
	return raw, nil
}

func hashAndMGF(h crypto.Hash) (pkcs11.MechanismType, uint64, error) {
	switch h {
	case crypto.SHA1:
		return pkcs11.MechSHA1, pkcs11.MGF1SHA1, nil
	case crypto.SHA256:
		return pkcs11.MechSHA256, pkcs11.MGF1SHA256, nil
	case crypto.SHA384:
		return pkcs11.MechSHA384, pkcs11.MGF1SHA384, nil
	case crypto.SHA512:
		return pkcs11.MechSHA512, pkcs11.MGF1SHA512, nil
	default:
		return 0, 0, fmt.Errorf("pkcs11/client: unsupported hash %v", h)
	}
}
