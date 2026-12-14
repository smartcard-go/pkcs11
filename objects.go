package pkcs11

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
)

// Standard ASN.1 DER-encoded curve OIDs for CKA_EC_PARAMS (RFC 5480 / RFC 8410 / PKCS#11 v3.2).
var (
	oidP256    = mustMarshalOID(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	oidP384    = mustMarshalOID(asn1.ObjectIdentifier{1, 3, 132, 0, 34})
	oidP521    = mustMarshalOID(asn1.ObjectIdentifier{1, 3, 132, 0, 35})
	oidEd25519 = mustMarshalOID(asn1.ObjectIdentifier{1, 3, 101, 112})
	oidX25519  = mustMarshalOID(asn1.ObjectIdentifier{1, 3, 101, 110})
)

func mustMarshalOID(oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic(err)
	}
	return b
}

// Object represents a single PKCS#11 object (certificate, public key, private
// key, secret key, or raw data object) returned by a [Session].
type Object struct {
	// UniqueKey optionally gives the framework a stable key so object handles
	// stay consistent across repeated FindObjects calls within a session.
	UniqueKey string

	// Attributes holds the object's PKCS#11 CKA_* attributes.
	Attributes []Attribute

	// SensitiveAttributes marks attributes (such as CKA_VALUE on non-extractable
	// private/secret keys) that must return CKR_ATTRIBUTE_SENSITIVE if queried.
	SensitiveAttributes map[AttributeType]bool

	// Optional Go crypto capabilities attached to key objects.
	PublicKey    crypto.PublicKey
	Signer       crypto.Signer
	Decrypter    crypto.Decrypter
	ECDH         ECDHKey
	Decapsulator Decapsulator

	// ML-KEM encapsulation public key bytes and parameter set (PKCS#11 v3.2).
	MLKEMEncapKey []byte
	MLKEMParamSet ParameterSet

	// ML-DSA raw public key bytes and parameter set (PKCS#11 v3.2).
	MLDSAPubKey   []byte
	MLDSAParamSet ParameterSet
}

// Attr returns the raw bytes for attribute type t, if explicitly present on o.
func (o *Object) Attr(t AttributeType) ([]byte, bool) {
	for i := len(o.Attributes) - 1; i >= 0; i-- {
		if o.Attributes[i].Type == t {
			return o.Attributes[i].Value, true
		}
	}
	return nil, false
}

// SetAttr adds or replaces attribute a on o.
func (o *Object) SetAttr(a Attribute) {
	for i := range o.Attributes {
		if o.Attributes[i].Type == a.Type {
			o.Attributes[i] = a
			return
		}
	}
	o.Attributes = append(o.Attributes, a)
}

// EffectiveAttr returns the explicit attribute value for t on o if set, or the
// OASIS PKCS#11 v3.2 class default from [Object.DefaultAttr] otherwise.
func (o *Object) EffectiveAttr(t AttributeType) ([]byte, bool) {
	if val, ok := o.Attr(t); ok {
		return val, true
	}
	return o.DefaultAttr(t)
}

func (o *Object) boolAttr(t AttributeType, fallback bool) bool {
	if v, ok := o.Attr(t); ok && len(v) == 1 {
		return v[0] != 0
	}
	return fallback
}

// DefaultAttr returns the OASIS PKCS#11 v3.2 default attribute value for t
// based on o's CKA_CLASS when the attribute was not explicitly populated.
// Returns (nil, false) if t is not valid for o's class or CKA_CLASS is unset.
func (o *Object) DefaultAttr(t AttributeType) ([]byte, bool) {
	rawClass, ok := o.Attr(AttrClass)
	if !ok {
		return nil, false
	}
	clsVal, ok := DecodeUlong(rawClass)
	if !ok {
		return nil, false
	}
	cls := ObjectClass(clsVal)
	switch cls {
	case ClassData, ClassCertificate, ClassPublicKey, ClassPrivateKey, ClassSecretKey:
	default:
		return nil, false
	}

	// Common storage object defaults (PKCS#11 v3.2 §4.4).
	switch t {
	case AttrToken:
		return []byte{0}, true
	case AttrPrivate:
		return []byte{0}, true
	case AttrModifiable:
		return []byte{0}, true
	case AttrCopyable:
		return []byte{0}, true
	case AttrDestroyable:
		return []byte{0}, true
	case AttrLabel:
		return []byte{}, true
	case AttrUniqueID:
		return []byte(o.UniqueKey), true
	}

	// Common key object defaults (PKCS#11 v3.2 §4.7).
	if cls == ClassPublicKey || cls == ClassPrivateKey || cls == ClassSecretKey {
		switch t {
		case AttrID, AttrStartDate, AttrEndDate, AttrAllowedMechanisms:
			return []byte{}, true
		case AttrDerive, AttrLocal:
			return []byte{0}, true
		case AttrKeyGenMechanism:
			return EncodeUnavailableUlong(), true
		}
	}

	switch cls {
	case ClassPublicKey:
		switch t {
		case AttrSubject, AttrWrapTemplate:
			return []byte{}, true
		case AttrEncrypt, AttrVerify, AttrVerifyRecover, AttrWrap, AttrTrusted, AttrEncapsulate:
			return []byte{0}, true
		case AttrPublicKeyInfo:
			if o.PublicKey != nil {
				if der, err := x509.MarshalPKIXPublicKey(o.PublicKey); err == nil {
					return der, true
				}
			}
			return []byte{}, true
		}

	case ClassPrivateKey:
		switch t {
		case AttrSubject, AttrUnwrapTemplate:
			return []byte{}, true
		case AttrSensitive, AttrAlwaysSensitive:
			if cls == ClassPrivateKey && t == AttrSensitive {
				return []byte{1}, true
			}
			if o.boolAttr(AttrSensitive, true) {
				return []byte{1}, true
			}
			return []byte{0}, true
		case AttrExtractable:
			return []byte{0}, true
		case AttrNeverExtractable:
			if !o.boolAttr(AttrExtractable, false) {
				return []byte{1}, true
			}
			return []byte{0}, true
		case AttrDecrypt, AttrSign, AttrSignRecover, AttrUnwrap,
			AttrWrapWithTrusted, AttrAlwaysAuthenticate, AttrDecapsulate:
			return []byte{0}, true
		case AttrPublicKeyInfo:
			if o.PublicKey != nil {
				if der, err := x509.MarshalPKIXPublicKey(o.PublicKey); err == nil {
					return der, true
				}
			}
			return []byte{}, true
		}

	case ClassCertificate:
		switch t {
		case AttrTrusted:
			return []byte{0}, true
		case AttrCertificateCategory, AttrJavaMIDPSecurityDomain:
			return EncodeUlong(0), true
		case AttrURL, AttrHashOfSubjectPublicKey, AttrHashOfIssuerPublicKey,
			AttrStartDate, AttrEndDate, AttrPublicKeyInfo:
			return []byte{}, true
		case AttrNameHashAlgorithm:
			return EncodeUlong(uint64(MechSHA1)), true
		case AttrCheckValue:
			if val, ok := o.Attr(AttrValue); ok && len(val) > 0 {
				sum := sha1.Sum(val)
				return sum[:3], true
			}
			return []byte{}, true
		}

	case ClassSecretKey:
		switch t {
		case AttrSensitive:
			return []byte{0}, true
		case AttrExtractable:
			return []byte{1}, true
		case AttrAlwaysSensitive:
			if o.boolAttr(AttrSensitive, false) {
				return []byte{1}, true
			}
			return []byte{0}, true
		case AttrNeverExtractable:
			if !o.boolAttr(AttrExtractable, true) {
				return []byte{1}, true
			}
			return []byte{0}, true
		case AttrEncrypt, AttrDecrypt, AttrSign, AttrVerify, AttrWrap, AttrUnwrap,
			AttrTrusted, AttrWrapWithTrusted:
			return []byte{0}, true
		case AttrCheckValue, AttrWrapTemplate, AttrUnwrapTemplate, AttrDeriveTemplate:
			return []byte{}, true
		}

	case ClassData:
		switch t {
		case AttrApplication, AttrObjectID, AttrValue:
			return []byte{}, true
		}
	}

	return nil, false
}

// Match reports whether o satisfies every attribute in template, consulting
// OASIS PKCS#11 v3.2 class defaults when an attribute is not explicitly stored.
func (o *Object) Match(template []Attribute) bool {
	for _, want := range template {
		if o.SensitiveAttributes[want.Type] {
			return false
		}
		got, ok := o.EffectiveAttr(want.Type)
		if !ok || !bytes.Equal(got, want.Value) {
			return false
		}
	}
	return true
}

// KeyOption customizes synthesized public/private key objects.
type KeyOption func(*keyOptions)

type keyOptions struct {
	token              bool
	private            bool
	alwaysAuthenticate bool
	local              *bool
	modifiable         *bool
	copyable           *bool
	destroyable        *bool
	decrypter          crypto.Decrypter
	ecdhKey            ECDHKey
	subject            []byte
	extraPub           []Attribute
	extraPriv          []Attribute
}

func (cfg *keyOptions) appendOptionalFlags(dst ...*[]Attribute) {
	apply := func(typ AttributeType, v *bool) {
		if v == nil {
			return
		}
		a := AttrBool(typ, *v)
		for _, slicePtr := range dst {
			*slicePtr = append(*slicePtr, a)
		}
	}
	apply(AttrLocal, cfg.local)
	apply(AttrModifiable, cfg.modifiable)
	apply(AttrCopyable, cfg.copyable)
	apply(AttrDestroyable, cfg.destroyable)
}

// WithToken sets CKA_TOKEN (defaults to true).
func WithToken(v bool) KeyOption { return func(o *keyOptions) { o.token = v } }

// WithPrivate sets CKA_PRIVATE on the private key object (defaults to true).
func WithPrivate(v bool) KeyOption { return func(o *keyOptions) { o.private = v } }

// WithAlwaysAuthenticate sets CKA_ALWAYS_AUTHENTICATE=true on the private key.
func WithAlwaysAuthenticate() KeyOption { return func(o *keyOptions) { o.alwaysAuthenticate = true } }

// WithLocal sets CKA_LOCAL on synthesized public and private key objects
// (e.g. true when generated on-token via C_GenerateKeyPair).
func WithLocal(v bool) KeyOption {
	return func(o *keyOptions) { o.local = &v }
}

// WithModifiable sets CKA_MODIFIABLE on synthesized key objects.
func WithModifiable(v bool) KeyOption {
	return func(o *keyOptions) { o.modifiable = &v }
}

// WithCopyable sets CKA_COPYABLE on synthesized key objects.
func WithCopyable(v bool) KeyOption {
	return func(o *keyOptions) { o.copyable = &v }
}

// WithDestroyable sets CKA_DESTROYABLE on synthesized key objects.
func WithDestroyable(v bool) KeyOption {
	return func(o *keyOptions) { o.destroyable = &v }
}

// WithDecrypter attaches a crypto.Decrypter (e.g. RSA decryption) to the private key.
func WithDecrypter(d crypto.Decrypter) KeyOption { return func(o *keyOptions) { o.decrypter = d } }

// WithECDH attaches an [ECDHKey] (e.g. P-256/P-384/P-521/X25519 key agreement) to the private key.
func WithECDH(k ECDHKey) KeyOption { return func(o *keyOptions) { o.ecdhKey = k } }

// WithSubject sets CKA_SUBJECT (DER-encoded X.509 subject) on both key objects.
func WithSubject(rawSubject []byte) KeyOption {
	return func(o *keyOptions) { o.subject = bytes.Clone(rawSubject) }
}

// WithExtraAttributes appends additional CKA_* attributes to both key objects.
func WithExtraAttributes(attrs ...Attribute) KeyOption {
	return func(o *keyOptions) {
		o.extraPub = append(o.extraPub, attrs...)
		o.extraPriv = append(o.extraPriv, attrs...)
	}
}

// NewCertificateObject synthesizes a CKO_CERTIFICATE (CKC_X_509) [Object] from
// an [*x509.Certificate] with all standard PKCS#11 attributes populated.
func NewCertificateObject(id []byte, label string, cert *x509.Certificate) Object {
	serialDER, _ := asn1.Marshal(cert.SerialNumber)
	attrs := []Attribute{
		AttrUlong(AttrClass, uint64(ClassCertificate)),
		AttrUlong(AttrCertificateType, uint64(CertX509)),
		AttrBool(AttrToken, true),
		AttrBool(AttrPrivate, false),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
		AttrBytes(AttrSubject, cert.RawSubject),
		AttrBytes(AttrIssuer, cert.RawIssuer),
		AttrBytes(AttrSerialNumber, serialDER),
		AttrBytes(AttrValue, cert.Raw),
	}
	if len(cert.RawSubjectPublicKeyInfo) > 0 {
		attrs = append(attrs, AttrBytes(AttrPublicKeyInfo, cert.RawSubjectPublicKeyInfo))
	}
	return Object{
		UniqueKey:  "cert:" + hex.EncodeToString(id) + ":" + label,
		Attributes: attrs,
	}
}

// NewKeyPairObjects synthesizes matching CKO_PUBLIC_KEY and CKO_PRIVATE_KEY
// objects from a Go crypto.Signer (RSA, ECDSA, or Ed25519) or ECDH key.
// Pass [WithDecrypter] and/or [WithECDH] to enable decryption or ECDH derivation.
func NewKeyPairObjects(id []byte, label string, signer crypto.Signer, opts ...KeyOption) (pubObj, privObj Object) {
	cfg := keyOptions{token: true, private: true}
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}

	var pub crypto.PublicKey
	if signer != nil {
		pub = signer.Public()
	} else if cfg.decrypter != nil {
		pub = cfg.decrypter.Public()
	} else if cfg.ecdhKey != nil {
		pub = cfg.ecdhKey.Public()
	}

	if cfg.decrypter == nil {
		if d, ok := signer.(crypto.Decrypter); ok {
			cfg.decrypter = d
		}
	}
	if cfg.ecdhKey == nil {
		if e, ok := signer.(ECDHKey); ok {
			cfg.ecdhKey = e
		} else if ecPriv, ok := signer.(*ecdsa.PrivateKey); ok {
			if ecdhPriv, err := ecPriv.ECDH(); err == nil {
				cfg.ecdhKey = ecdhPriv
			}
		}
	}

	keyType, pubAttrs := publicKeyAttributes(pub)

	canSign := signer != nil
	canDecrypt := cfg.decrypter != nil
	canDerive := cfg.ecdhKey != nil
	canVerify := canSign && (keyType == KeyRSA || keyType == KeyEC || keyType == KeyECEdwards)
	canEncrypt := canDecrypt && keyType == KeyRSA

	basePub := []Attribute{
		AttrUlong(AttrClass, uint64(ClassPublicKey)),
		AttrUlong(AttrKeyType, uint64(keyType)),
		AttrBool(AttrToken, cfg.token),
		AttrBool(AttrPrivate, false),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
		AttrBool(AttrVerify, canVerify),
		AttrBool(AttrEncrypt, canEncrypt),
	}
	basePriv := []Attribute{
		AttrUlong(AttrClass, uint64(ClassPrivateKey)),
		AttrUlong(AttrKeyType, uint64(keyType)),
		AttrBool(AttrToken, cfg.token),
		AttrBool(AttrPrivate, cfg.private),
		AttrBool(AttrSensitive, true),
		AttrBool(AttrExtractable, false),
		AttrBool(AttrAlwaysAuthenticate, cfg.alwaysAuthenticate),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
		AttrBool(AttrSign, canSign),
		AttrBool(AttrDecrypt, canDecrypt),
		AttrBool(AttrDerive, canDerive),
	}
	if len(cfg.subject) > 0 {
		basePub = append(basePub, AttrBytes(AttrSubject, cfg.subject))
		basePriv = append(basePriv, AttrBytes(AttrSubject, cfg.subject))
	}
	cfg.appendOptionalFlags(&basePub, &basePriv)

	// Include public key parameters on the private key too (required by OpenSSL/OpenSSH/NSS).
	basePub = append(basePub, pubAttrs...)
	basePriv = append(basePriv, pubAttrs...)
	basePub = append(basePub, cfg.extraPub...)
	basePriv = append(basePriv, cfg.extraPriv...)

	sens := map[AttributeType]bool{AttrValue: true}
	if keyType == KeyRSA {
		sens[AttrPrivateExponent] = true
		sens[AttrPrime1] = true
		sens[AttrPrime2] = true
		sens[AttrExponent1] = true
		sens[AttrExponent2] = true
		sens[AttrCoefficient] = true
	}

	hexID := hex.EncodeToString(id)
	pubObj = Object{
		UniqueKey:  "pub:" + hexID + ":" + label,
		Attributes: basePub,
		PublicKey:  pub,
	}
	privObj = Object{
		UniqueKey:           "priv:" + hexID + ":" + label,
		Attributes:          basePriv,
		SensitiveAttributes: sens,
		PublicKey:           pub,
		Signer:              signer,
		Decrypter:           cfg.decrypter,
		ECDH:                cfg.ecdhKey,
	}
	return pubObj, privObj
}

// NewMLKEMKeyPairObjects synthesizes PKCS#11 v3.2 CKK_ML_KEM public and private
// key objects (ML-KEM-512, ML-KEM-768, or ML-KEM-1024) supporting
// C_EncapsulateKey and C_DecapsulateKey.
func NewMLKEMKeyPairObjects(id []byte, label string, paramSet ParameterSet, encapKey []byte, decap Decapsulator, opts ...KeyOption) (pubObj, privObj Object) {
	cfg := keyOptions{token: true, private: true}
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	pubAttrs := []Attribute{
		AttrUlong(AttrClass, uint64(ClassPublicKey)),
		AttrUlong(AttrKeyType, uint64(KeyMLKEM)),
		AttrUlong(AttrParameterSet, uint64(paramSet)),
		AttrBool(AttrToken, cfg.token),
		AttrBool(AttrPrivate, false),
		AttrBool(AttrEncapsulate, true),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
		AttrBytes(AttrValue, encapKey),
	}
	privAttrs := []Attribute{
		AttrUlong(AttrClass, uint64(ClassPrivateKey)),
		AttrUlong(AttrKeyType, uint64(KeyMLKEM)),
		AttrUlong(AttrParameterSet, uint64(paramSet)),
		AttrBool(AttrToken, cfg.token),
		AttrBool(AttrPrivate, cfg.private),
		AttrBool(AttrSensitive, true),
		AttrBool(AttrExtractable, false),
		AttrBool(AttrDecapsulate, decap != nil),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
	}
	cfg.appendOptionalFlags(&pubAttrs, &privAttrs)
	pubAttrs = append(pubAttrs, cfg.extraPub...)
	privAttrs = append(privAttrs, cfg.extraPriv...)

	hexID := hex.EncodeToString(id)
	pubObj = Object{
		UniqueKey:     "pub:mlkem:" + hexID + ":" + label,
		Attributes:    pubAttrs,
		MLKEMEncapKey: bytes.Clone(encapKey),
		MLKEMParamSet: paramSet,
	}
	privObj = Object{
		UniqueKey:           "priv:mlkem:" + hexID + ":" + label,
		Attributes:          privAttrs,
		SensitiveAttributes: map[AttributeType]bool{AttrValue: true},
		Decapsulator:        decap,
		MLKEMEncapKey:       bytes.Clone(encapKey),
		MLKEMParamSet:       paramSet,
	}
	return pubObj, privObj
}

// NewMLDSAKeyPairObjects synthesizes PKCS#11 v3.2 CKK_ML_DSA public and private
// key objects (ML-DSA-44, ML-DSA-65, or ML-DSA-87) supporting CKM_ML_DSA.
func NewMLDSAKeyPairObjects(id []byte, label string, paramSet ParameterSet, rawPub []byte, signer crypto.Signer, opts ...KeyOption) (pubObj, privObj Object) {
	cfg := keyOptions{token: true, private: true}
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	pubAttrs := []Attribute{
		AttrUlong(AttrClass, uint64(ClassPublicKey)),
		AttrUlong(AttrKeyType, uint64(KeyMLDSA)),
		AttrUlong(AttrParameterSet, uint64(paramSet)),
		AttrBool(AttrToken, cfg.token),
		AttrBool(AttrPrivate, false),
		AttrBool(AttrVerify, true),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
		AttrBytes(AttrValue, rawPub),
	}
	privAttrs := []Attribute{
		AttrUlong(AttrClass, uint64(ClassPrivateKey)),
		AttrUlong(AttrKeyType, uint64(KeyMLDSA)),
		AttrUlong(AttrParameterSet, uint64(paramSet)),
		AttrBool(AttrToken, cfg.token),
		AttrBool(AttrPrivate, cfg.private),
		AttrBool(AttrSensitive, true),
		AttrBool(AttrExtractable, false),
		AttrBool(AttrSign, signer != nil),
		AttrBytes(AttrID, id),
		AttrString(AttrLabel, label),
	}
	cfg.appendOptionalFlags(&pubAttrs, &privAttrs)
	pubAttrs = append(pubAttrs, cfg.extraPub...)
	privAttrs = append(privAttrs, cfg.extraPriv...)

	hexID := hex.EncodeToString(id)
	pubObj = Object{
		UniqueKey:     "pub:mldsa:" + hexID + ":" + label,
		Attributes:    pubAttrs,
		MLDSAPubKey:   bytes.Clone(rawPub),
		MLDSAParamSet: paramSet,
	}
	privObj = Object{
		UniqueKey:           "priv:mldsa:" + hexID + ":" + label,
		Attributes:          privAttrs,
		SensitiveAttributes: map[AttributeType]bool{AttrValue: true},
		Signer:              signer,
		MLDSAPubKey:         bytes.Clone(rawPub),
		MLDSAParamSet:       paramSet,
	}
	return pubObj, privObj
}

// NewSecretKeyObject synthesizes a CKO_SECRET_KEY object (e.g. output of
// C_DeriveKey, C_EncapsulateKey, or C_DecapsulateKey).
func NewSecretKeyObject(keyType KeyType, secret []byte, template []Attribute) Object {
	sensitive := false
	extractable := true
	for _, a := range template {
		if a.Type == AttrSensitive && len(a.Value) == 1 {
			sensitive = a.Value[0] != 0
		}
		if a.Type == AttrExtractable && len(a.Value) == 1 {
			extractable = a.Value[0] != 0
		}
	}
	obj := Object{
		Attributes: []Attribute{
			AttrUlong(AttrClass, uint64(ClassSecretKey)),
			AttrUlong(AttrKeyType, uint64(keyType)),
			AttrBool(AttrToken, false),
			AttrBool(AttrPrivate, false),
			AttrBool(AttrSensitive, sensitive),
			AttrBool(AttrExtractable, extractable),
			AttrUlong(AttrValueLen, uint64(len(secret))),
			AttrBytes(AttrValue, secret),
		},
	}
	for _, a := range template {
		if a.Type != AttrValue && a.Type != AttrValueLen {
			obj.SetAttr(a)
		}
	}
	if sensitive || !extractable {
		obj.SensitiveAttributes = map[AttributeType]bool{AttrValue: true}
	}
	return obj
}

// NewRawObject builds a custom PKCS#11 object directly from raw CKA_* attributes.
func NewRawObject(attrs ...Attribute) Object {
	cp := make([]Attribute, len(attrs))
	for i, a := range attrs {
		cp[i] = AttrBytes(a.Type, a.Value)
	}
	return Object{Attributes: cp}
}

func publicKeyAttributes(pub crypto.PublicKey) (KeyType, []Attribute) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		eBytes := big.NewInt(int64(k.E)).Bytes()
		return KeyRSA, []Attribute{
			AttrBytes(AttrModulus, k.N.Bytes()),
			AttrUlong(AttrModulusBits, uint64(k.N.BitLen())),
			AttrBytes(AttrPublicExponent, eBytes),
		}
	case *ecdsa.PublicKey:
		ecdhPub, err := k.ECDH()
		if err != nil {
			return KeyEC, nil
		}
		ptDER, _ := asn1.Marshal(ecdhPub.Bytes())
		return KeyEC, []Attribute{
			AttrBytes(AttrECParams, curveOID(k.Curve)),
			AttrBytes(AttrECPoint, ptDER),
		}
	case ed25519.PublicKey:
		ptDER, _ := asn1.Marshal([]byte(k))
		return KeyECEdwards, []Attribute{
			AttrBytes(AttrECParams, oidEd25519),
			AttrBytes(AttrECPoint, ptDER),
		}
	case *ecdh.PublicKey:
		ptDER, _ := asn1.Marshal(k.Bytes())
		switch k.Curve() {
		case ecdh.X25519():
			return KeyECMontgomery, []Attribute{
				AttrBytes(AttrECParams, oidX25519),
				AttrBytes(AttrECPoint, ptDER),
			}
		case ecdh.P256():
			return KeyEC, []Attribute{AttrBytes(AttrECParams, oidP256), AttrBytes(AttrECPoint, ptDER)}
		case ecdh.P384():
			return KeyEC, []Attribute{AttrBytes(AttrECParams, oidP384), AttrBytes(AttrECPoint, ptDER)}
		case ecdh.P521():
			return KeyEC, []Attribute{AttrBytes(AttrECParams, oidP521), AttrBytes(AttrECPoint, ptDER)}
		}
	case *mlkem.EncapsulationKey768:
		return KeyMLKEM, []Attribute{
			AttrUlong(AttrParameterSet, uint64(ParamMLKEM768)),
			AttrBytes(AttrValue, k.Bytes()),
		}
	case *mlkem.EncapsulationKey1024:
		return KeyMLKEM, []Attribute{
			AttrUlong(AttrParameterSet, uint64(ParamMLKEM1024)),
			AttrBytes(AttrValue, k.Bytes()),
		}
	}
	return KeyGenericSecret, nil
}

func curveOID(c elliptic.Curve) []byte {
	switch c {
	case elliptic.P256():
		return oidP256
	case elliptic.P384():
		return oidP384
	case elliptic.P521():
		return oidP521
	default:
		return nil
	}
}
