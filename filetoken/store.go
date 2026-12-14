package filetoken

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"slices"

	"github.com/smartcard-go/pkcs11"
)

const (
	storeSchemaVersion = 1
	stateFilename      = "token.json"
	pbkdf2Iterations   = 100_000
)

type storeState struct {
	Version            int            `json:"version"`
	Label              string         `json:"label"`
	Serial             string         `json:"serial"`
	NextID             uint64         `json:"next_id"`
	UserPINInitialized bool           `json:"user_pin_initialized"`
	UserPIN            *storedPIN     `json:"user_pin,omitempty"`
	SOPIN              *storedPIN     `json:"so_pin,omitempty"`
	Objects            []storedObject `json:"objects"`
}

type storedPIN struct {
	Algorithm  string `json:"algorithm"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Hash       []byte `json:"hash"`
}

type storedAttr struct {
	Type  uint64  `json:"type"`
	Ulong *uint64 `json:"ulong,omitempty"`
	Value []byte  `json:"value,omitempty"`
}

type storedObject struct {
	UniqueKey           string       `json:"unique_key,omitempty"`
	Attributes          []storedAttr `json:"attributes"`
	SensitiveAttributes []uint64     `json:"sensitive_attributes,omitempty"`
	KeyFormat           string       `json:"key_format,omitempty"`
	KeyData             []byte       `json:"key_data,omitempty"`
	ParamSet            uint64       `json:"param_set,omitempty"`
}

func cloneStoredPIN(p *storedPIN) *storedPIN {
	if p == nil {
		return nil
	}
	return &storedPIN{
		Algorithm:  p.Algorithm,
		Iterations: p.Iterations,
		Salt:       bytes.Clone(p.Salt),
		Hash:       bytes.Clone(p.Hash),
	}
}

func hashPIN(pin []byte) (*storedPIN, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("filetoken: generate salt: %w", err)
	}
	sum, err := pbkdf2.Key(sha256.New, string(pin), salt, pbkdf2Iterations, 32)
	if err != nil {
		return nil, fmt.Errorf("filetoken: hash PIN: %w", err)
	}
	return &storedPIN{
		Algorithm:  "pbkdf2-sha256",
		Iterations: pbkdf2Iterations,
		Salt:       salt,
		Hash:       sum,
	}, nil
}

func verifyPIN(pin []byte, stored *storedPIN) bool {
	if stored == nil || stored.Algorithm != "pbkdf2-sha256" || stored.Iterations <= 0 {
		return false
	}
	if len(stored.Salt) == 0 || len(stored.Hash) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, string(pin), stored.Salt, stored.Iterations, len(stored.Hash))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, stored.Hash) == 1
}

type mldsaSigner struct {
	*mldsa.PrivateKey
}

func (s mldsaSigner) SignWithContext(msg, ctx []byte) ([]byte, error) {
	return s.Sign(nil, msg, &mldsa.Options{Context: string(ctx)})
}

func mldsaParamsFromSet(ps pkcs11.ParameterSet) (mldsa.Parameters, bool) {
	switch ps {
	case pkcs11.ParamMLDSA44:
		return mldsa.MLDSA44(), true
	case pkcs11.ParamMLDSA65:
		return mldsa.MLDSA65(), true
	case pkcs11.ParamMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

func isUlongAttr(t pkcs11.AttributeType) bool {
	switch t {
	case pkcs11.AttrClass,
		pkcs11.AttrCertificateType,
		pkcs11.AttrCertificateCategory,
		pkcs11.AttrJavaMIDPSecurityDomain,
		pkcs11.AttrNameHashAlgorithm,
		pkcs11.AttrKeyType,
		pkcs11.AttrModulusBits,
		pkcs11.AttrValueLen,
		pkcs11.AttrKeyGenMechanism,
		pkcs11.AttrParameterSet:
		return true
	default:
		return false
	}
}

func isPrivateComponentAttr(t pkcs11.AttributeType) bool {
	switch t {
	case pkcs11.AttrValue,
		pkcs11.AttrPrivateExponent,
		pkcs11.AttrPrime1,
		pkcs11.AttrPrime2,
		pkcs11.AttrExponent1,
		pkcs11.AttrExponent2,
		pkcs11.AttrCoefficient:
		return true
	default:
		return false
	}
}

func cloneObject(obj pkcs11.Object) pkcs11.Object {
	cp := pkcs11.Object{
		UniqueKey:     obj.UniqueKey,
		Attributes:    make([]pkcs11.Attribute, len(obj.Attributes)),
		PublicKey:     obj.PublicKey,
		Signer:        obj.Signer,
		Decrypter:     obj.Decrypter,
		ECDH:          obj.ECDH,
		Decapsulator:  obj.Decapsulator,
		MLKEMEncapKey: bytes.Clone(obj.MLKEMEncapKey),
		MLKEMParamSet: obj.MLKEMParamSet,
		MLDSAPubKey:   bytes.Clone(obj.MLDSAPubKey),
		MLDSAParamSet: obj.MLDSAParamSet,
	}
	for i, a := range obj.Attributes {
		cp.Attributes[i] = pkcs11.AttrBytes(a.Type, a.Value)
	}
	if len(obj.SensitiveAttributes) > 0 {
		cp.SensitiveAttributes = make(map[pkcs11.AttributeType]bool, len(obj.SensitiveAttributes))
		for k, v := range obj.SensitiveAttributes {
			if v {
				cp.SensitiveAttributes[k] = true
			}
		}
	}
	return cp
}

func cloneObjects(objs []pkcs11.Object) []pkcs11.Object {
	out := make([]pkcs11.Object, len(objs))
	for i, o := range objs {
		out[i] = cloneObject(o)
	}
	return out
}

func serializeObject(obj pkcs11.Object) (storedObject, error) {
	so := storedObject{
		UniqueKey:  obj.UniqueKey,
		Attributes: make([]storedAttr, 0, len(obj.Attributes)),
	}
	for _, a := range obj.Attributes {
		sa := storedAttr{Type: uint64(a.Type)}
		if isUlongAttr(a.Type) {
			if u, ok := pkcs11.DecodeUlong(a.Value); ok {
				uv := u
				sa.Ulong = &uv
				so.Attributes = append(so.Attributes, sa)
				continue
			}
		}
		if len(a.Value) > 0 {
			sa.Value = bytes.Clone(a.Value)
		}
		so.Attributes = append(so.Attributes, sa)
	}
	if len(obj.SensitiveAttributes) > 0 {
		sens := make([]uint64, 0, len(obj.SensitiveAttributes))
		for t, yes := range obj.SensitiveAttributes {
			if yes {
				sens = append(sens, uint64(t))
			}
		}
		slices.Sort(sens)
		so.SensitiveAttributes = sens
	}

	clsVal, hasCls := findAttrUlong(obj.Attributes, pkcs11.AttrClass)
	cls := pkcs11.ObjectClass(clsVal)

	switch {
	case (hasCls && cls == pkcs11.ClassPrivateKey) || obj.Signer != nil || obj.Decrypter != nil || obj.ECDH != nil || obj.Decapsulator != nil:
		if err := serializePrivateKey(&so, obj); err != nil {
			return storedObject{}, err
		}
	case (hasCls && cls == pkcs11.ClassPublicKey) || obj.PublicKey != nil || len(obj.MLKEMEncapKey) > 0 || len(obj.MLDSAPubKey) > 0:
		if err := serializePublicKey(&so, obj); err != nil {
			return storedObject{}, err
		}
	}
	return so, nil
}

func serializePrivateKey(so *storedObject, obj pkcs11.Object) error {
	if obj.Decapsulator != nil {
		switch dk := obj.Decapsulator.(type) {
		case *mlkem.DecapsulationKey768:
			so.KeyFormat = "mlkem-priv"
			so.KeyData = dk.Bytes()
			so.ParamSet = uint64(pkcs11.ParamMLKEM768)
			return nil
		case *mlkem.DecapsulationKey1024:
			so.KeyFormat = "mlkem-priv"
			so.KeyData = dk.Bytes()
			so.ParamSet = uint64(pkcs11.ParamMLKEM1024)
			return nil
		default:
			return fmt.Errorf("filetoken: unsupported Decapsulator type %T", obj.Decapsulator)
		}
	}

	var mlKey *mldsa.PrivateKey
	switch s := obj.Signer.(type) {
	case mldsaSigner:
		mlKey = s.PrivateKey
	case *mldsa.PrivateKey:
		mlKey = s
	}
	if mlKey != nil {
		ps := obj.MLDSAParamSet
		if ps == 0 {
			if rawPS, ok := findAttrUlong(obj.Attributes, pkcs11.AttrParameterSet); ok {
				ps = pkcs11.ParameterSet(rawPS)
			}
		}
		if _, ok := mldsaParamsFromSet(ps); !ok {
			return fmt.Errorf("filetoken: invalid ML-DSA parameter set %d", ps)
		}
		so.KeyFormat = "mldsa-priv"
		so.KeyData = mlKey.Bytes()
		so.ParamSet = uint64(ps)
		return nil
	}

	var pkcs8Key any
	switch {
	case obj.Signer != nil:
		pkcs8Key = obj.Signer
	case obj.Decrypter != nil:
		pkcs8Key = obj.Decrypter
	case obj.ECDH != nil:
		pkcs8Key = obj.ECDH
	default:
		return nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(pkcs8Key)
	if err != nil {
		return fmt.Errorf("filetoken: marshal PKCS#8 private key: %w", err)
	}
	so.KeyFormat = "pkcs8"
	so.KeyData = der
	return nil
}

func serializePublicKey(so *storedObject, obj pkcs11.Object) error {
	if len(obj.MLKEMEncapKey) > 0 {
		ps := obj.MLKEMParamSet
		if ps == 0 {
			if rawPS, ok := findAttrUlong(obj.Attributes, pkcs11.AttrParameterSet); ok {
				ps = pkcs11.ParameterSet(rawPS)
			}
		}
		so.KeyFormat = "mlkem-pub"
		so.KeyData = bytes.Clone(obj.MLKEMEncapKey)
		so.ParamSet = uint64(ps)
		return nil
	}
	if len(obj.MLDSAPubKey) > 0 {
		ps := obj.MLDSAParamSet
		if ps == 0 {
			if rawPS, ok := findAttrUlong(obj.Attributes, pkcs11.AttrParameterSet); ok {
				ps = pkcs11.ParameterSet(rawPS)
			}
		}
		so.KeyFormat = "mldsa-pub"
		so.KeyData = bytes.Clone(obj.MLDSAPubKey)
		so.ParamSet = uint64(ps)
		return nil
	}
	if obj.PublicKey == nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(obj.PublicKey)
	if err != nil {
		return fmt.Errorf("filetoken: marshal SPKI public key: %w", err)
	}
	so.KeyFormat = "spki"
	so.KeyData = der
	return nil
}

func hydrateObject(so storedObject) (pkcs11.Object, error) {
	obj := pkcs11.Object{
		UniqueKey:  so.UniqueKey,
		Attributes: make([]pkcs11.Attribute, len(so.Attributes)),
	}
	for i, sa := range so.Attributes {
		t := pkcs11.AttributeType(sa.Type)
		if sa.Ulong != nil {
			obj.Attributes[i] = pkcs11.AttrUlong(t, *sa.Ulong)
		} else {
			obj.Attributes[i] = pkcs11.AttrBytes(t, sa.Value)
		}
	}
	if len(so.SensitiveAttributes) > 0 {
		obj.SensitiveAttributes = make(map[pkcs11.AttributeType]bool, len(so.SensitiveAttributes))
		for _, t := range so.SensitiveAttributes {
			obj.SensitiveAttributes[pkcs11.AttributeType(t)] = true
		}
	}

	switch so.KeyFormat {
	case "":
		return obj, nil
	case "spki":
		pub, err := x509.ParsePKIXPublicKey(so.KeyData)
		if err != nil {
			return pkcs11.Object{}, fmt.Errorf("filetoken: parse SPKI public key: %w", err)
		}
		obj.PublicKey = pub
	case "mlkem-pub":
		ps := pkcs11.ParameterSet(so.ParamSet)
		switch ps {
		case pkcs11.ParamMLKEM768:
			if _, err := mlkem.NewEncapsulationKey768(so.KeyData); err != nil {
				return pkcs11.Object{}, fmt.Errorf("filetoken: parse ML-KEM-768 public key: %w", err)
			}
		case pkcs11.ParamMLKEM1024:
			if _, err := mlkem.NewEncapsulationKey1024(so.KeyData); err != nil {
				return pkcs11.Object{}, fmt.Errorf("filetoken: parse ML-KEM-1024 public key: %w", err)
			}
		default:
			return pkcs11.Object{}, fmt.Errorf("filetoken: unsupported ML-KEM parameter set %d", ps)
		}
		obj.MLKEMEncapKey = bytes.Clone(so.KeyData)
		obj.MLKEMParamSet = ps
	case "mldsa-pub":
		ps := pkcs11.ParameterSet(so.ParamSet)
		params, ok := mldsaParamsFromSet(ps)
		if !ok {
			return pkcs11.Object{}, fmt.Errorf("filetoken: unsupported ML-DSA parameter set %d", ps)
		}
		if _, err := mldsa.NewPublicKey(params, so.KeyData); err != nil {
			return pkcs11.Object{}, fmt.Errorf("filetoken: parse ML-DSA public key: %w", err)
		}
		obj.MLDSAPubKey = bytes.Clone(so.KeyData)
		obj.MLDSAParamSet = ps
	case "pkcs8":
		priv, err := x509.ParsePKCS8PrivateKey(so.KeyData)
		if err != nil {
			return pkcs11.Object{}, fmt.Errorf("filetoken: parse PKCS#8 private key: %w", err)
		}
		switch k := priv.(type) {
		case *rsa.PrivateKey:
			obj.PublicKey = &k.PublicKey
			obj.Signer = k
			obj.Decrypter = k
		case *ecdsa.PrivateKey:
			obj.PublicKey = &k.PublicKey
			obj.Signer = k
			if ek, err := k.ECDH(); err == nil {
				obj.ECDH = ek
			}
		case ed25519.PrivateKey:
			obj.PublicKey = k.Public()
			obj.Signer = k
		case *ecdh.PrivateKey:
			obj.PublicKey = k.PublicKey()
			obj.ECDH = k
		default:
			return pkcs11.Object{}, fmt.Errorf("filetoken: unsupported PKCS#8 private key %T", priv)
		}
	case "mlkem-priv":
		ps := pkcs11.ParameterSet(so.ParamSet)
		switch ps {
		case pkcs11.ParamMLKEM768:
			dk, err := mlkem.NewDecapsulationKey768(so.KeyData)
			if err != nil {
				return pkcs11.Object{}, fmt.Errorf("filetoken: parse ML-KEM-768 private key: %w", err)
			}
			obj.Decapsulator = dk
			obj.MLKEMEncapKey = dk.EncapsulationKey().Bytes()
			obj.MLKEMParamSet = ps
		case pkcs11.ParamMLKEM1024:
			dk, err := mlkem.NewDecapsulationKey1024(so.KeyData)
			if err != nil {
				return pkcs11.Object{}, fmt.Errorf("filetoken: parse ML-KEM-1024 private key: %w", err)
			}
			obj.Decapsulator = dk
			obj.MLKEMEncapKey = dk.EncapsulationKey().Bytes()
			obj.MLKEMParamSet = ps
		default:
			return pkcs11.Object{}, fmt.Errorf("filetoken: unsupported ML-KEM parameter set %d", ps)
		}
	case "mldsa-priv":
		ps := pkcs11.ParameterSet(so.ParamSet)
		params, ok := mldsaParamsFromSet(ps)
		if !ok {
			return pkcs11.Object{}, fmt.Errorf("filetoken: unsupported ML-DSA parameter set %d", ps)
		}
		sk, err := mldsa.NewPrivateKey(params, so.KeyData)
		if err != nil {
			return pkcs11.Object{}, fmt.Errorf("filetoken: parse ML-DSA private key: %w", err)
		}
		obj.Signer = mldsaSigner{sk}
		obj.MLDSAPubKey = sk.PublicKey().Bytes()
		obj.MLDSAParamSet = ps
	default:
		return pkcs11.Object{}, fmt.Errorf("filetoken: unknown key format %q", so.KeyFormat)
	}
	return obj, nil
}

func writeFileAtomic(dir, path string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("filetoken: mkdir %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, "token-*.tmp")
	if err != nil {
		return fmt.Errorf("filetoken: create temp file: %w", err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("filetoken: chmod temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("filetoken: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("filetoken: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("filetoken: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("filetoken: rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false
	return nil
}

func (t *Token) reloadLocked() error {
	raw, err := os.ReadFile(t.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("filetoken: read %s: %w", t.statePath, err)
	}
	if t.lastRaw != nil && bytes.Equal(raw, t.lastRaw) {
		return nil
	}
	var st storeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("filetoken: decode %s: %w", t.statePath, err)
	}
	if st.Version != storeSchemaVersion {
		return fmt.Errorf("filetoken: unsupported store version %d", st.Version)
	}
	objs := make([]pkcs11.Object, len(st.Objects))
	for i, so := range st.Objects {
		obj, err := hydrateObject(so)
		if err != nil {
			return fmt.Errorf("filetoken: hydrate object %d (%q): %w", i, so.UniqueKey, err)
		}
		objs[i] = obj
	}
	t.label = st.Label
	t.serial = st.Serial
	t.nextID = st.NextID
	t.userPINInit = st.UserPINInitialized
	t.userPIN = cloneStoredPIN(st.UserPIN)
	t.soPIN = cloneStoredPIN(st.SOPIN)
	t.objects = objs
	t.lastRaw = bytes.Clone(raw)
	return nil
}

func (t *Token) saveLocked() error {
	stored := make([]storedObject, len(t.objects))
	for i, obj := range t.objects {
		so, err := serializeObject(obj)
		if err != nil {
			return err
		}
		stored[i] = so
	}
	st := storeState{
		Version:            storeSchemaVersion,
		Label:              t.label,
		Serial:             t.serial,
		NextID:             t.nextID,
		UserPINInitialized: t.userPINInit,
		UserPIN:            cloneStoredPIN(t.userPIN),
		SOPIN:              cloneStoredPIN(t.soPIN),
		Objects:            stored,
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("filetoken: encode %s: %w", t.statePath, err)
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic(t.dir, t.statePath, raw); err != nil {
		return err
	}
	t.lastRaw = raw
	return nil
}

func buildObjectFromTemplate(template []pkcs11.Attribute, isToken bool) (pkcs11.Object, error) {
	clsVal, _ := findAttrUlong(template, pkcs11.AttrClass)
	cls := pkcs11.ObjectClass(clsVal)

	var obj pkcs11.Object
	switch cls {
	case pkcs11.ClassCertificate:
		if rawCert := findAttrBytes(template, nil, pkcs11.AttrValue); len(rawCert) > 0 {
			if cert, err := x509.ParseCertificate(rawCert); err == nil {
				id := findAttrBytes(template, nil, pkcs11.AttrID)
				label := string(findAttrBytes(template, nil, pkcs11.AttrLabel))
				obj = pkcs11.NewCertificateObject(id, label, cert)
				for _, a := range template {
					obj.SetAttr(pkcs11.AttrBytes(a.Type, a.Value))
				}
			} else {
				obj = pkcs11.NewRawObject(template...)
			}
		} else {
			obj = pkcs11.NewRawObject(template...)
		}

	case pkcs11.ClassPublicKey:
		o, err := buildPublicKeyFromTemplate(template)
		if err != nil {
			return pkcs11.Object{}, err
		}
		obj = o

	case pkcs11.ClassPrivateKey:
		o, err := buildPrivateKeyFromTemplate(template)
		if err != nil {
			return pkcs11.Object{}, err
		}
		obj = o

	default:
		obj = pkcs11.NewRawObject(template...)
	}

	obj.SetAttr(pkcs11.AttrBool(pkcs11.AttrToken, isToken))
	for _, flag := range []pkcs11.AttributeType{
		pkcs11.AttrModifiable,
		pkcs11.AttrCopyable,
		pkcs11.AttrDestroyable,
	} {
		if _, set := obj.Attr(flag); !set {
			obj.SetAttr(pkcs11.AttrBool(flag, true))
		}
	}
	return obj, nil
}

func buildPublicKeyFromTemplate(template []pkcs11.Attribute) (pkcs11.Object, error) {
	obj := pkcs11.NewRawObject(template...)
	ktVal, hasKT := findAttrUlong(template, pkcs11.AttrKeyType)
	if !hasKT {
		return obj, nil
	}
	kt := pkcs11.KeyType(ktVal)
	switch kt {
	case pkcs11.KeyRSA:
		nBytes := findAttrBytes(template, nil, pkcs11.AttrModulus)
		eBytes := findAttrBytes(template, nil, pkcs11.AttrPublicExponent)
		if len(nBytes) == 0 || len(eBytes) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || !eBig.IsInt64() {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		ev := eBig.Int64()
		if ev <= 1 || ev > math.MaxInt {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		pub := &rsa.PublicKey{N: n, E: int(ev)}
		obj.PublicKey = pub
		if _, ok := obj.Attr(pkcs11.AttrModulusBits); !ok {
			obj.SetAttr(pkcs11.AttrUlong(pkcs11.AttrModulusBits, uint64(n.BitLen())))
		}

	case pkcs11.KeyEC:
		params := findAttrBytes(template, nil, pkcs11.AttrECParams)
		ecPt := findAttrBytes(template, nil, pkcs11.AttrECPoint)
		if len(params) == 0 || len(ecPt) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		curve, ecdhCurve, err := curveAndECDHFromParams(params)
		if err != nil {
			return pkcs11.Object{}, err
		}
		rawPt, err := unwrapECPoint(ecPt)
		if err != nil {
			return pkcs11.Object{}, err
		}
		if _, err := ecdhCurve.NewPublicKey(rawPt); err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		coordLen := (curve.Params().BitSize + 7) / 8
		if len(rawPt) != 1+2*coordLen || rawPt[0] != 0x04 {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.PublicKey = &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(rawPt[1 : 1+coordLen]),
			Y:     new(big.Int).SetBytes(rawPt[1+coordLen:]),
		}

	case pkcs11.KeyECEdwards:
		ecPt := findAttrBytes(template, nil, pkcs11.AttrECPoint)
		if len(ecPt) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		rawPt, err := unwrapRawECPoint(ecPt, ed25519.PublicKeySize)
		if err != nil {
			return pkcs11.Object{}, err
		}
		obj.PublicKey = ed25519.PublicKey(rawPt)

	case pkcs11.KeyECMontgomery:
		ecPt := findAttrBytes(template, nil, pkcs11.AttrECPoint)
		if len(ecPt) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		rawPt, err := unwrapRawECPoint(ecPt, 32)
		if err != nil {
			return pkcs11.Object{}, err
		}
		pub, err := ecdh.X25519().NewPublicKey(rawPt)
		if err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.PublicKey = pub

	case pkcs11.KeyMLKEM:
		psVal, hasPS := findAttrUlong(template, pkcs11.AttrParameterSet)
		rawVal := findAttrBytes(template, nil, pkcs11.AttrValue)
		if !hasPS || len(rawVal) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		ps := pkcs11.ParameterSet(psVal)
		switch ps {
		case pkcs11.ParamMLKEM768:
			if _, err := mlkem.NewEncapsulationKey768(rawVal); err != nil {
				return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
			}
		case pkcs11.ParamMLKEM1024:
			if _, err := mlkem.NewEncapsulationKey1024(rawVal); err != nil {
				return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
			}
		default:
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.MLKEMEncapKey = bytes.Clone(rawVal)
		obj.MLKEMParamSet = ps

	case pkcs11.KeyMLDSA:
		psVal, hasPS := findAttrUlong(template, pkcs11.AttrParameterSet)
		rawVal := findAttrBytes(template, nil, pkcs11.AttrValue)
		if !hasPS || len(rawVal) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		ps := pkcs11.ParameterSet(psVal)
		params, ok := mldsaParamsFromSet(ps)
		if !ok {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		if _, err := mldsa.NewPublicKey(params, rawVal); err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.MLDSAPubKey = bytes.Clone(rawVal)
		obj.MLDSAParamSet = ps
	}
	return obj, nil
}

func buildPrivateKeyFromTemplate(template []pkcs11.Attribute) (pkcs11.Object, error) {
	stripped := make([]pkcs11.Attribute, 0, len(template))
	for _, a := range template {
		if !isPrivateComponentAttr(a.Type) {
			stripped = append(stripped, a)
		}
	}
	obj := pkcs11.NewRawObject(stripped...)
	obj.SensitiveAttributes = map[pkcs11.AttributeType]bool{
		pkcs11.AttrValue:           true,
		pkcs11.AttrPrivateExponent: true,
		pkcs11.AttrPrime1:          true,
		pkcs11.AttrPrime2:          true,
		pkcs11.AttrExponent1:       true,
		pkcs11.AttrExponent2:       true,
		pkcs11.AttrCoefficient:     true,
	}

	ktVal, hasKT := findAttrUlong(template, pkcs11.AttrKeyType)
	if !hasKT {
		return obj, nil
	}
	kt := pkcs11.KeyType(ktVal)
	switch kt {
	case pkcs11.KeyRSA:
		nBytes := findAttrBytes(template, nil, pkcs11.AttrModulus)
		eBytes := findAttrBytes(template, nil, pkcs11.AttrPublicExponent)
		dBytes := findAttrBytes(template, nil, pkcs11.AttrPrivateExponent)
		pBytes := findAttrBytes(template, nil, pkcs11.AttrPrime1)
		qBytes := findAttrBytes(template, nil, pkcs11.AttrPrime2)
		if len(nBytes) == 0 || len(eBytes) == 0 || len(dBytes) == 0 || len(pBytes) == 0 || len(qBytes) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || !eBig.IsInt64() {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		ev := eBig.Int64()
		if ev <= 1 || ev > math.MaxInt {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		rk := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: n, E: int(ev)},
			D:         new(big.Int).SetBytes(dBytes),
			Primes: []*big.Int{
				new(big.Int).SetBytes(pBytes),
				new(big.Int).SetBytes(qBytes),
			},
		}
		rk.Precompute()
		if err := rk.Validate(); err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.PublicKey = &rk.PublicKey
		obj.Signer = rk
		obj.Decrypter = rk
		if _, ok := obj.Attr(pkcs11.AttrModulusBits); !ok {
			obj.SetAttr(pkcs11.AttrUlong(pkcs11.AttrModulusBits, uint64(n.BitLen())))
		}

	case pkcs11.KeyEC:
		params := findAttrBytes(template, nil, pkcs11.AttrECParams)
		dRaw := findAttrBytes(template, nil, pkcs11.AttrValue)
		if len(params) == 0 || len(dRaw) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		curve, ecdhCurve, err := curveAndECDHFromParams(params)
		if err != nil {
			return pkcs11.Object{}, err
		}
		coordLen := (curve.Params().BitSize + 7) / 8
		dTrim := bytes.TrimLeft(dRaw, "\x00")
		if len(dTrim) > coordLen {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		padded := make([]byte, coordLen)
		copy(padded[coordLen-len(dTrim):], dTrim)

		ecdhPriv, err := ecdhCurve.NewPrivateKey(padded)
		if err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		rawPub := ecdhPriv.PublicKey().Bytes()
		if len(rawPub) != 1+2*coordLen || rawPub[0] != 0x04 {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		ecPriv := &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				Curve: curve,
				X:     new(big.Int).SetBytes(rawPub[1 : 1+coordLen]),
				Y:     new(big.Int).SetBytes(rawPub[1+coordLen:]),
			},
			D: new(big.Int).SetBytes(padded),
		}
		obj.PublicKey = &ecPriv.PublicKey
		obj.Signer = ecPriv
		obj.ECDH = ecdhPriv
		if _, ok := obj.Attr(pkcs11.AttrECPoint); !ok {
			if ptDER, err := asn1.Marshal(rawPub); err == nil {
				obj.SetAttr(pkcs11.AttrBytes(pkcs11.AttrECPoint, ptDER))
			}
		}

	case pkcs11.KeyECEdwards:
		rawVal := findAttrBytes(template, nil, pkcs11.AttrValue)
		var sk ed25519.PrivateKey
		switch len(rawVal) {
		case ed25519.SeedSize:
			sk = ed25519.NewKeyFromSeed(rawVal)
		case ed25519.PrivateKeySize:
			sk = ed25519.PrivateKey(bytes.Clone(rawVal))
			check := ed25519.NewKeyFromSeed(sk.Seed())
			if !bytes.Equal(check, sk) {
				return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
			}
		case 0:
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		default:
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.PublicKey = sk.Public()
		obj.Signer = sk
		if _, ok := obj.Attr(pkcs11.AttrECParams); !ok {
			if oidDER, err := asn1.Marshal(oidCurveEd25519); err == nil {
				obj.SetAttr(pkcs11.AttrBytes(pkcs11.AttrECParams, oidDER))
			}
		}
		if _, ok := obj.Attr(pkcs11.AttrECPoint); !ok {
			if ptDER, err := asn1.Marshal([]byte(sk.Public().(ed25519.PublicKey))); err == nil {
				obj.SetAttr(pkcs11.AttrBytes(pkcs11.AttrECPoint, ptDER))
			}
		}

	case pkcs11.KeyECMontgomery:
		rawVal := findAttrBytes(template, nil, pkcs11.AttrValue)
		if len(rawVal) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		xKey, err := ecdh.X25519().NewPrivateKey(rawVal)
		if err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.PublicKey = xKey.PublicKey()
		obj.ECDH = xKey
		if _, ok := obj.Attr(pkcs11.AttrECParams); !ok {
			if oidDER, err := asn1.Marshal(oidCurveX25519); err == nil {
				obj.SetAttr(pkcs11.AttrBytes(pkcs11.AttrECParams, oidDER))
			}
		}
		if _, ok := obj.Attr(pkcs11.AttrECPoint); !ok {
			if ptDER, err := asn1.Marshal(xKey.PublicKey().Bytes()); err == nil {
				obj.SetAttr(pkcs11.AttrBytes(pkcs11.AttrECPoint, ptDER))
			}
		}

	case pkcs11.KeyMLKEM:
		psVal, hasPS := findAttrUlong(template, pkcs11.AttrParameterSet)
		rawVal := findAttrBytes(template, nil, pkcs11.AttrValue)
		if !hasPS || len(rawVal) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		ps := pkcs11.ParameterSet(psVal)
		switch ps {
		case pkcs11.ParamMLKEM768:
			dk, err := mlkem.NewDecapsulationKey768(rawVal)
			if err != nil {
				return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
			}
			obj.Decapsulator = dk
			obj.MLKEMEncapKey = dk.EncapsulationKey().Bytes()
			obj.MLKEMParamSet = ps
		case pkcs11.ParamMLKEM1024:
			dk, err := mlkem.NewDecapsulationKey1024(rawVal)
			if err != nil {
				return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
			}
			obj.Decapsulator = dk
			obj.MLKEMEncapKey = dk.EncapsulationKey().Bytes()
			obj.MLKEMParamSet = ps
		default:
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}

	case pkcs11.KeyMLDSA:
		psVal, hasPS := findAttrUlong(template, pkcs11.AttrParameterSet)
		rawVal := findAttrBytes(template, nil, pkcs11.AttrValue)
		if !hasPS || len(rawVal) == 0 {
			return pkcs11.Object{}, pkcs11.ErrTemplateIncomplete
		}
		ps := pkcs11.ParameterSet(psVal)
		params, ok := mldsaParamsFromSet(ps)
		if !ok {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		sk, err := mldsa.NewPrivateKey(params, rawVal)
		if err != nil {
			return pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		obj.Signer = mldsaSigner{sk}
		obj.MLDSAPubKey = sk.PublicKey().Bytes()
		obj.MLDSAParamSet = ps
	}
	return obj, nil
}

func curveAndECDHFromParams(params []byte) (elliptic.Curve, ecdh.Curve, error) {
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(params, &oid); err != nil {
		return nil, nil, pkcs11.ErrTemplateInconsistent
	}
	switch {
	case oid.Equal(oidCurveP256):
		return elliptic.P256(), ecdh.P256(), nil
	case oid.Equal(oidCurveP384):
		return elliptic.P384(), ecdh.P384(), nil
	case oid.Equal(oidCurveP521):
		return elliptic.P521(), ecdh.P521(), nil
	default:
		return nil, nil, pkcs11.ErrTemplateInconsistent
	}
}

func unwrapECPoint(ecPt []byte) ([]byte, error) {
	var octet []byte
	if rest, err := asn1.Unmarshal(ecPt, &octet); err == nil && len(rest) == 0 && len(octet) > 0 {
		return octet, nil
	}
	if len(ecPt) > 0 && ecPt[0] == 0x04 {
		return ecPt, nil
	}
	return nil, pkcs11.ErrTemplateInconsistent
}

func unwrapRawECPoint(ecPt []byte, wantLen int) ([]byte, error) {
	var octet []byte
	if rest, err := asn1.Unmarshal(ecPt, &octet); err == nil && len(rest) == 0 && len(octet) == wantLen {
		return octet, nil
	}
	if len(ecPt) == wantLen {
		return ecPt, nil
	}
	return nil, pkcs11.ErrTemplateInconsistent
}
