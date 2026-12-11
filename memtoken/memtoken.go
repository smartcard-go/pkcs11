// Package memtoken provides a pure-Go, in-memory reference implementation of
// [pkcs11.Provider]. It is designed both as a working blueprint for custom
// hardware/software PKCS#11 backends and as a ready-to-use test token.
package memtoken

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/smartcard-go/pkcs11"
)

// Default PINs for the in-memory reference token.
const (
	DefaultUserPIN = "123456"
	DefaultSOPIN   = "12345678"
)

// Option configures a [Provider].
type Option func(*config)

type config struct {
	label   string
	serial  string
	userPIN []byte
	soPIN   []byte
	empty   bool
}

// WithLabel sets the token label (defaults to "smartcard-go memtoken").
func WithLabel(label string) Option { return func(c *config) { c.label = label } }

// WithSerial sets the token serial number (defaults to "00000001").
func WithSerial(serial string) Option { return func(c *config) { c.serial = serial } }

// WithUserPIN overrides the initial user PIN (defaults to [DefaultUserPIN]).
func WithUserPIN(pin string) Option { return func(c *config) { c.userPIN = []byte(pin) } }

// WithSOPIN overrides the initial Security Officer PIN (defaults to [DefaultSOPIN]).
func WithSOPIN(pin string) Option { return func(c *config) { c.soPIN = []byte(pin) } }

// WithoutSeedKeys creates an empty token without pre-seeded keys or certificates.
func WithoutSeedKeys() Option { return func(c *config) { c.empty = true } }

// Provider is an in-memory [pkcs11.Provider] backed by Go stdlib cryptography.
type Provider struct {
	slot *Slot
}

// NewProvider returns a new in-memory [Provider] pre-seeded with RSA-2048
// (with a self-signed X.509 certificate), ECDSA P-256, Ed25519, X25519, and
// ML-KEM-768 keys unless [WithoutSeedKeys] is passed.
func NewProvider(opts ...Option) *Provider {
	cfg := config{
		label:   "smartcard-go memtoken",
		serial:  "00000001",
		userPIN: []byte(DefaultUserPIN),
		soPIN:   []byte(DefaultSOPIN),
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	tok := &Token{
		label:   cfg.label,
		serial:  cfg.serial,
		userPIN: bytes.Clone(cfg.userPIN),
		soPIN:   bytes.Clone(cfg.soPIN),
	}
	if !cfg.empty {
		if err := tok.seedDefaults(); err != nil {
			panic(fmt.Sprintf("memtoken: seed defaults: %v", err))
		}
	}
	return &Provider{
		slot: &Slot{id: 0, token: tok},
	}
}

// Info implements [pkcs11.Provider].
func (p *Provider) Info() pkcs11.LibraryInfo {
	return pkcs11.LibraryInfo{
		ManufacturerID:     "smartcard-go",
		LibraryDescription: "In-Memory Reference PKCS#11 v3.2",
		LibraryVersion:     pkcs11.Version{Major: 1, Minor: 0},
	}
}

// Slots implements [pkcs11.Provider].
func (p *Provider) Slots(tokenPresent bool) ([]pkcs11.Slot, error) {
	return []pkcs11.Slot{p.slot}, nil
}

// Token returns the underlying in-memory [Token] so callers or tests can
// inspect or add objects directly.
func (p *Provider) Token() *Token { return p.slot.token }

// Slot implements [pkcs11.Slot].
type Slot struct {
	id    uint64
	token *Token
}

// ID implements [pkcs11.Slot].
func (s *Slot) ID() uint64 { return s.id }

// Info implements [pkcs11.Slot].
func (s *Slot) Info() pkcs11.SlotInfo {
	return pkcs11.SlotInfo{
		Description:     "smartcard-go Virtual Slot 0",
		ManufacturerID:  "smartcard-go",
		Flags:           pkcs11.SlotTokenPresent,
		HardwareVersion: pkcs11.Version{Major: 1, Minor: 0},
		FirmwareVersion: pkcs11.Version{Major: 1, Minor: 0},
	}
}

// Token implements [pkcs11.Slot].
func (s *Slot) Token() (pkcs11.Token, error) { return s.token, nil }

// Token implements [pkcs11.Token] with thread-safe in-memory key storage.
type Token struct {
	mu      sync.RWMutex
	label   string
	serial  string
	userPIN []byte
	soPIN   []byte
	objects []pkcs11.Object
	nextID  uint64
}

// Info implements [pkcs11.Token].
func (t *Token) Info() pkcs11.TokenInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return pkcs11.TokenInfo{
		Label:          t.label,
		ManufacturerID: "smartcard-go",
		Model:          "MemToken v3.2",
		SerialNumber:   t.serial,
		Flags: pkcs11.TokenRNG |
			pkcs11.TokenLoginRequired |
			pkcs11.TokenUserPINInitialized |
			pkcs11.TokenInitialized,
		MinPINLen:       4,
		MaxPINLen:       64,
		HardwareVersion: pkcs11.Version{Major: 1, Minor: 0},
		FirmwareVersion: pkcs11.Version{Major: 1, Minor: 0},
	}
}

// AddObjects appends one or more pre-built [pkcs11.Object] entries to the token.
func (t *Token) AddObjects(objs ...pkcs11.Object) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.objects = append(t.objects, objs...)
}

// OpenSession implements [pkcs11.Token].
func (t *Token) OpenSession(rw bool) (pkcs11.Session, error) {
	return &Session{token: t, rw: rw}, nil
}

func (t *Token) seedDefaults() error {
	// 1. RSA-2048 key pair + self-signed X.509 certificate.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "smartcard-go memtoken RSA-2048",
			Organization: []string{"smartcard-go"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	rsaPub, rsaPriv := pkcs11.NewKeyPairObjects([]byte{0x01}, "RSA-2048", rsaKey, pkcs11.WithSubject(cert.RawSubject))
	rsaCert := pkcs11.NewCertificateObject([]byte{0x01}, "RSA-2048", cert)

	// 2. ECDSA P-256 key pair (supports signing + ECDH1_DERIVE).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ecPub, ecPriv := pkcs11.NewKeyPairObjects([]byte{0x02}, "EC-P256", ecKey)

	// 3. Ed25519 key pair (CKM_EDDSA).
	_, edPrivKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	edPub, edPriv := pkcs11.NewKeyPairObjects([]byte{0x03}, "Ed25519", edPrivKey)

	// 4. X25519 key pair (CKM_ECDH1_DERIVE).
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	xPub, xPriv := pkcs11.NewKeyPairObjects([]byte{0x04}, "X25519", nil, pkcs11.WithECDH(xKey))

	// 5. ML-KEM-768 key pair (PKCS#11 v3.2 C_EncapsulateKey / C_DecapsulateKey).
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	kemPub, kemPriv := pkcs11.NewMLKEMKeyPairObjects(
		[]byte{0x05}, "ML-KEM-768", pkcs11.ParamMLKEM768,
		dk.EncapsulationKey().Bytes(), dk,
	)

	t.objects = append(t.objects,
		rsaCert, rsaPub, rsaPriv,
		ecPub, ecPriv,
		edPub, edPriv,
		xPub, xPriv,
		kemPub, kemPriv,
	)
	t.nextID = 0x10
	return nil
}

// Session implements [pkcs11.Session], [pkcs11.Authenticator],
// [pkcs11.PINManager], [pkcs11.KeyGenerator], and [pkcs11.ObjectManager].
type Session struct {
	mu       sync.Mutex
	token    *Token
	rw       bool
	loggedIn bool
	userType pkcs11.UserType
}

// Close implements [pkcs11.Session].
func (s *Session) Close() error { return nil }

// Objects implements [pkcs11.Session], hiding CKA_PRIVATE=true objects until logged in.
func (s *Session) Objects() ([]pkcs11.Object, error) {
	s.mu.Lock()
	authed := s.loggedIn
	s.mu.Unlock()

	s.token.mu.RLock()
	defer s.token.mu.RUnlock()

	out := make([]pkcs11.Object, 0, len(s.token.objects))
	for _, obj := range s.token.objects {
		if !authed && isPrivateObject(obj) {
			continue
		}
		out = append(out, obj)
	}
	return out, nil
}

func isPrivateObject(obj pkcs11.Object) bool {
	v, ok := obj.Attr(pkcs11.AttrPrivate)
	return ok && len(v) == 1 && v[0] != 0
}

// Login implements [pkcs11.Authenticator].
func (s *Session) Login(user pkcs11.UserType, pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loggedIn && user != pkcs11.UserContextSpecific {
		return pkcs11.ErrUserAlreadyLoggedIn
	}
	s.token.mu.RLock()
	var want []byte
	switch user {
	case pkcs11.UserNormal, pkcs11.UserContextSpecific:
		want = s.token.userPIN
	case pkcs11.UserSO:
		want = s.token.soPIN
	default:
		s.token.mu.RUnlock()
		return pkcs11.ErrUserTypeInvalid
	}
	ok := subtle.ConstantTimeCompare(pin, want) == 1
	s.token.mu.RUnlock()
	if !ok {
		return pkcs11.ErrPINIncorrect
	}
	s.loggedIn = true
	s.userType = user
	return nil
}

// Logout implements [pkcs11.Authenticator].
func (s *Session) Logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loggedIn {
		return pkcs11.ErrUserNotLoggedIn
	}
	s.loggedIn = false
	return nil
}

// InitPIN implements [pkcs11.PINManager].
func (s *Session) InitPIN(pin []byte) error {
	s.mu.Lock()
	isSO := s.loggedIn && s.userType == pkcs11.UserSO
	s.mu.Unlock()
	if !isSO {
		return pkcs11.ErrUserNotLoggedIn
	}
	if len(pin) < 4 || len(pin) > 64 {
		return pkcs11.ErrPINLenRange
	}
	s.token.mu.Lock()
	clear(s.token.userPIN)
	s.token.userPIN = bytes.Clone(pin)
	s.token.mu.Unlock()
	return nil
}

// SetPIN implements [pkcs11.PINManager].
func (s *Session) SetPIN(oldPIN, newPIN []byte) error {
	if len(newPIN) < 4 || len(newPIN) > 64 {
		return pkcs11.ErrPINLenRange
	}
	s.mu.Lock()
	user := s.userType
	authed := s.loggedIn
	s.mu.Unlock()

	s.token.mu.Lock()
	defer s.token.mu.Unlock()

	target := &s.token.userPIN
	if authed && user == pkcs11.UserSO {
		target = &s.token.soPIN
	}
	if subtle.ConstantTimeCompare(oldPIN, *target) != 1 {
		return pkcs11.ErrPINIncorrect
	}
	clear(*target)
	*target = bytes.Clone(newPIN)
	return nil
}

// GenerateKeyPair implements [pkcs11.KeyGenerator].
func (s *Session) GenerateKeyPair(mech pkcs11.Mechanism, pubTemplate, privTemplate []pkcs11.Attribute) (pkcs11.Object, pkcs11.Object, error) {
	s.mu.Lock()
	authed := s.loggedIn
	s.mu.Unlock()
	if !authed {
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrUserNotLoggedIn
	}

	id := findAttrBytes(privTemplate, pubTemplate, pkcs11.AttrID)
	label := string(findAttrBytes(privTemplate, pubTemplate, pkcs11.AttrLabel))
	isToken := findAttrBool(privTemplate, pubTemplate, pkcs11.AttrToken, true)

	s.token.mu.Lock()
	if len(id) == 0 {
		s.token.nextID++
		id = []byte{byte(s.token.nextID >> 8), byte(s.token.nextID)}
	}
	if label == "" {
		label = fmt.Sprintf("key-%x", id)
	}
	s.token.mu.Unlock()

	opts := []pkcs11.KeyOption{pkcs11.WithToken(isToken), pkcs11.WithLocal(true)}
	var pubObj, privObj pkcs11.Object

	switch mech.Type {
	case pkcs11.MechRSAKeyPairGen:
		bits := 2048
		if v, ok := findAttrUlong(pubTemplate, pkcs11.AttrModulusBits); ok {
			bits = int(v)
		}
		if bits < 2048 || bits > 4096 {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		pubObj, privObj = pkcs11.NewKeyPairObjects(id, label, key, opts...)

	case pkcs11.MechECKeyPairGen:
		curve, err := curveFromTemplate(pubTemplate)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, err
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		pubObj, privObj = pkcs11.NewKeyPairObjects(id, label, key, opts...)

	case pkcs11.MechECEdwardsKeyPairGen:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		pubObj, privObj = pkcs11.NewKeyPairObjects(id, label, key, opts...)

	case pkcs11.MechECMontgomeryKeyPairGn:
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		pubObj, privObj = pkcs11.NewKeyPairObjects(id, label, nil, append(opts, pkcs11.WithECDH(key))...)

	case pkcs11.MechMLKEMKeyPairGen:
		ps := pkcs11.ParamMLKEM768
		if v, ok := findAttrUlong(pubTemplate, pkcs11.AttrParameterSet); ok {
			ps = pkcs11.ParameterSet(v)
		}
		switch ps {
		case pkcs11.ParamMLKEM768:
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
			}
			pubObj, privObj = pkcs11.NewMLKEMKeyPairObjects(id, label, ps, dk.EncapsulationKey().Bytes(), dk, opts...)
		case pkcs11.ParamMLKEM1024:
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
			}
			pubObj, privObj = pkcs11.NewMLKEMKeyPairObjects(id, label, ps, dk.EncapsulationKey().Bytes(), dk, opts...)
		default:
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}

	default:
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrMechanismInvalid
	}

	if isToken {
		s.token.mu.Lock()
		s.token.objects = append(s.token.objects, pubObj, privObj)
		s.token.mu.Unlock()
	}
	return pubObj, privObj, nil
}

// CreateObject implements [pkcs11.ObjectManager].
func (s *Session) CreateObject(template []pkcs11.Attribute) (pkcs11.Object, error) {
	if !s.rw {
		for _, a := range template {
			if a.Type == pkcs11.AttrToken && len(a.Value) == 1 && a.Value[0] != 0 {
				return pkcs11.Object{}, pkcs11.ErrSessionReadOnly
			}
		}
	}
	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	s.token.nextID++
	obj := pkcs11.NewRawObject(template...)
	obj.UniqueKey = fmt.Sprintf("raw:%d", s.token.nextID)
	s.token.objects = append(s.token.objects, obj)
	return obj, nil
}

// DestroyObject implements [pkcs11.ObjectManager].
func (s *Session) DestroyObject(obj pkcs11.Object) error {
	if !s.rw {
		return pkcs11.ErrSessionReadOnly
	}
	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	idx := slices.IndexFunc(s.token.objects, func(o pkcs11.Object) bool {
		return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
	})
	if idx < 0 {
		return pkcs11.ErrObjectHandleInvalid
	}
	s.token.objects = slices.Delete(s.token.objects, idx, idx+1)
	return nil
}

func findAttrBytes(primary, fallback []pkcs11.Attribute, typ pkcs11.AttributeType) []byte {
	for _, a := range primary {
		if a.Type == typ {
			return bytes.Clone(a.Value)
		}
	}
	for _, a := range fallback {
		if a.Type == typ {
			return bytes.Clone(a.Value)
		}
	}
	return nil
}

func findAttrBool(primary, fallback []pkcs11.Attribute, typ pkcs11.AttributeType, def bool) bool {
	if b := findAttrBytes(primary, fallback, typ); len(b) == 1 {
		return b[0] != 0
	}
	return def
}

func findAttrUlong(attrs []pkcs11.Attribute, typ pkcs11.AttributeType) (uint64, bool) {
	for _, a := range attrs {
		if a.Type == typ {
			return pkcs11.DecodeUlong(a.Value)
		}
	}
	return 0, false
}

var (
	oidCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidCurveP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
)

func curveFromTemplate(attrs []pkcs11.Attribute) (elliptic.Curve, error) {
	for _, a := range attrs {
		if a.Type == pkcs11.AttrECParams {
			var oid asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(a.Value, &oid); err != nil {
				return nil, pkcs11.ErrTemplateInconsistent
			}
			switch {
			case oid.Equal(oidCurveP256):
				return elliptic.P256(), nil
			case oid.Equal(oidCurveP384):
				return elliptic.P384(), nil
			case oid.Equal(oidCurveP521):
				return elliptic.P521(), nil
			default:
				return nil, pkcs11.ErrTemplateInconsistent
			}
		}
	}
	return elliptic.P256(), nil
}
