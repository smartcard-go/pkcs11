// Package filetoken provides a pure-Go, filesystem-backed persistent
// implementation of [pkcs11.Provider]. State (salted PBKDF2-SHA256 PIN hashes,
// token metadata, keys, certificates, and data objects) is stored in a JSON
// file inside the configured directory so mutations persist across separate
// PKCS#11 process invocations.
package filetoken

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/pkcs11"
)

// Default settings for the filesystem reference token.
const (
	EnvDir         = "PKCS11_FILETOKEN_DIR"
	DefaultUserPIN = "123456"
	DefaultSOPIN   = "12345678"
)

// DefaultDir returns the token storage directory, honoring [EnvDir] if set,
// otherwise falling back to $XDG_CONFIG_HOME/smartcard-go/filetoken (or
// os.UserConfigDir) and finally a temp-directory fallback.
func DefaultDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv(EnvDir)); env != "" {
		return env, nil
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "smartcard-go", "filetoken"), nil
	}
	return filepath.Join(os.TempDir(), "smartcard-go-filetoken"), nil
}

// Option configures a [Provider]. Options for label, serial, initial PINs, and
// seeding apply when initializing a new store directory; existing stores are
// loaded directly from disk.
type Option func(*config)

type config struct {
	dir     string
	label   string
	serial  string
	userPIN []byte
	soPIN   []byte
	empty   bool
}

// WithDir sets the filesystem directory holding token state. When unset,
// [NewProvider] uses [DefaultDir].
func WithDir(dir string) Option { return func(c *config) { c.dir = dir } }

// WithLabel sets the initial token label (defaults to "smartcard-go filetoken").
func WithLabel(label string) Option { return func(c *config) { c.label = label } }

// WithSerial sets the initial token serial number (defaults to "00000001").
func WithSerial(serial string) Option { return func(c *config) { c.serial = serial } }

// WithUserPIN overrides the initial user PIN (defaults to [DefaultUserPIN]).
func WithUserPIN(pin string) Option { return func(c *config) { c.userPIN = []byte(pin) } }

// WithSOPIN overrides the initial Security Officer PIN (defaults to [DefaultSOPIN]).
func WithSOPIN(pin string) Option { return func(c *config) { c.soPIN = []byte(pin) } }

// WithoutSeedKeys creates an empty token without pre-seeded keys or certificates
// when initializing a new store directory.
func WithoutSeedKeys() Option { return func(c *config) { c.empty = true } }

// Provider is a filesystem-backed [pkcs11.Provider] using Go stdlib cryptography.
type Provider struct {
	slot *Slot
}

// NewProvider opens or initializes a persistent filesystem-backed [Provider].
// When the store directory does not yet contain a token state file, it is
// initialized and pre-seeded with RSA-2048 (+ self-signed X.509 certificate),
// ECDSA P-256, Ed25519, X25519, and ML-KEM-768 keys unless [WithoutSeedKeys] is
// passed.
func NewProvider(opts ...Option) (*Provider, error) {
	cfg := config{
		label:   "smartcard-go filetoken",
		serial:  "00000001",
		userPIN: []byte(DefaultUserPIN),
		soPIN:   []byte(DefaultSOPIN),
	}
	defer func() {
		clear(cfg.userPIN)
		clear(cfg.soPIN)
	}()
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	if cfg.dir == "" {
		dir, err := DefaultDir()
		if err != nil {
			return nil, err
		}
		cfg.dir = dir
	}
	if err := os.MkdirAll(cfg.dir, 0o700); err != nil {
		return nil, fmt.Errorf("filetoken: create dir %s: %w", cfg.dir, err)
	}

	tok := &Token{
		dir:       cfg.dir,
		statePath: filepath.Join(cfg.dir, stateFilename),
	}

	_, statErr := os.Stat(tok.statePath)
	switch {
	case statErr == nil:
		if err := tok.reloadLocked(); err != nil {
			return nil, err
		}
	case errors.Is(statErr, os.ErrNotExist):
		if len(cfg.userPIN) < 4 || len(cfg.userPIN) > 64 {
			return nil, pkcs11.ErrPINLenRange
		}
		if len(cfg.soPIN) < 4 || len(cfg.soPIN) > 64 {
			return nil, pkcs11.ErrPINLenRange
		}
		userHash, err := hashPIN(cfg.userPIN)
		if err != nil {
			return nil, err
		}
		soHash, err := hashPIN(cfg.soPIN)
		if err != nil {
			return nil, err
		}
		tok.label = cfg.label
		tok.serial = cfg.serial
		tok.nextID = 0x10
		tok.userPINInit = true
		tok.userPIN = userHash
		tok.soPIN = soHash
		if !cfg.empty {
			if err := tok.seedDefaults(); err != nil {
				return nil, fmt.Errorf("filetoken: seed defaults: %w", err)
			}
		}
		if err := tok.saveLocked(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("filetoken: stat %s: %w", tok.statePath, statErr)
	}

	return &Provider{
		slot: &Slot{id: 0, token: tok},
	}, nil
}

// Info implements [pkcs11.Provider].
func (p *Provider) Info() pkcs11.LibraryInfo {
	return pkcs11.LibraryInfo{
		ManufacturerID:     "smartcard-go",
		LibraryDescription: "Filesystem Reference PKCS#11 v3.2",
		LibraryVersion:     pkcs11.Version{Major: 1, Minor: 0},
	}
}

// Slots implements [pkcs11.Provider].
func (p *Provider) Slots(tokenPresent bool) ([]pkcs11.Slot, error) {
	return []pkcs11.Slot{p.slot}, nil
}

// Token returns the underlying persistent [Token] so callers or tests can
// inspect or add objects directly.
func (p *Provider) Token() *Token { return p.slot.token }

// Dir returns the storage directory path used by p.
func (p *Provider) Dir() string { return p.slot.token.dir }

// Slot implements [pkcs11.Slot] and [pkcs11.TokenInitializer].
type Slot struct {
	id    uint64
	token *Token
}

// ID implements [pkcs11.Slot].
func (s *Slot) ID() uint64 { return s.id }

// Info implements [pkcs11.Slot].
func (s *Slot) Info() pkcs11.SlotInfo {
	return pkcs11.SlotInfo{
		Description:     "smartcard-go FileToken Slot 0",
		ManufacturerID:  "smartcard-go",
		Flags:           pkcs11.SlotTokenPresent,
		HardwareVersion: pkcs11.Version{Major: 1, Minor: 0},
		FirmwareVersion: pkcs11.Version{Major: 1, Minor: 0},
	}
}

// Token implements [pkcs11.Slot].
func (s *Slot) Token() (pkcs11.Token, error) { return s.token, nil }

// InitToken implements [pkcs11.TokenInitializer], resetting the token on disk
// with a new label and SO PIN while erasing stored user PIN and token objects.
func (s *Slot) InitToken(soPIN []byte, label string) error {
	t := s.token
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.reloadLocked(); err != nil {
		return err
	}
	if t.soPIN != nil {
		if !verifyPIN(soPIN, t.soPIN) {
			return pkcs11.ErrPINIncorrect
		}
	} else if len(soPIN) < 4 || len(soPIN) > 64 {
		return pkcs11.ErrPINLenRange
	}

	trimmed := strings.TrimRight(label, " \x00")
	if trimmed == "" {
		trimmed = "smartcard-go filetoken"
	}
	soHash, err := hashPIN(soPIN)
	if err != nil {
		return err
	}

	oldLabel, oldNextID, oldInit := t.label, t.nextID, t.userPINInit
	oldUserPIN, oldSOPIN, oldObjs := t.userPIN, t.soPIN, t.objects

	t.label = trimmed
	t.soPIN = soHash
	t.userPIN = nil
	t.userPINInit = false
	t.objects = nil
	t.nextID = 0x10

	if err := t.saveLocked(); err != nil {
		t.label, t.nextID, t.userPINInit = oldLabel, oldNextID, oldInit
		t.userPIN, t.soPIN, t.objects = oldUserPIN, oldSOPIN, oldObjs
		return err
	}
	return nil
}

// Token implements [pkcs11.Token] with thread-safe, filesystem-backed storage.
type Token struct {
	mu          sync.Mutex
	dir         string
	statePath   string
	label       string
	serial      string
	userPINInit bool
	userPIN     *storedPIN
	soPIN       *storedPIN
	objects     []pkcs11.Object
	nextID      uint64
	lastRaw     []byte
}

// Dir returns the filesystem directory storing this token's state.
func (t *Token) Dir() string { return t.dir }

// Info implements [pkcs11.Token].
func (t *Token) Info() pkcs11.TokenInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.reloadLocked()

	flags := pkcs11.TokenRNG |
		pkcs11.TokenLoginRequired |
		pkcs11.TokenInitialized
	if t.userPINInit {
		flags |= pkcs11.TokenUserPINInitialized
	}
	return pkcs11.TokenInfo{
		Label:           t.label,
		ManufacturerID:  "smartcard-go",
		Model:           "FileToken v3.2",
		SerialNumber:    t.serial,
		Flags:           flags,
		MinPINLen:       4,
		MaxPINLen:       64,
		HardwareVersion: pkcs11.Version{Major: 1, Minor: 0},
		FirmwareVersion: pkcs11.Version{Major: 1, Minor: 0},
	}
}

func (t *Token) hasUniqueKeyLocked(key string) bool {
	for _, o := range t.objects {
		if o.UniqueKey == key {
			return true
		}
	}
	return false
}

func (t *Token) ensureUniqueKeyLocked(candidate string) string {
	if candidate == "" {
		t.nextID++
		candidate = fmt.Sprintf("obj:%d", t.nextID)
	}
	for t.hasUniqueKeyLocked(candidate) {
		t.nextID++
		candidate = fmt.Sprintf("%s#%d", candidate, t.nextID)
	}
	return candidate
}

// AddObjects appends one or more pre-built [pkcs11.Object] entries to the
// token and persists them to disk.
func (t *Token) AddObjects(objs ...pkcs11.Object) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.reloadLocked(); err != nil {
		return err
	}
	oldObjs := t.objects
	oldNextID := t.nextID
	next := cloneObjects(t.objects)
	t.objects = next
	for _, o := range objs {
		cp := cloneObject(o)
		cp.UniqueKey = t.ensureUniqueKeyLocked(cp.UniqueKey)
		t.objects = append(t.objects, cp)
	}
	if err := t.saveLocked(); err != nil {
		t.objects = oldObjs
		t.nextID = oldNextID
		return err
	}
	return nil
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
			CommonName:   "smartcard-go filetoken RSA-2048",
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
	defaultFlags := []pkcs11.KeyOption{
		pkcs11.WithModifiable(true),
		pkcs11.WithCopyable(true),
		pkcs11.WithDestroyable(true),
	}
	rsaPub, rsaPriv := pkcs11.NewKeyPairObjects([]byte{0x01}, "RSA-2048", rsaKey, append([]pkcs11.KeyOption{pkcs11.WithSubject(cert.RawSubject)}, defaultFlags...)...)
	rsaCert := pkcs11.NewCertificateObject([]byte{0x01}, "RSA-2048", cert)

	// 2. ECDSA P-256 key pair (supports signing + ECDH1_DERIVE).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ecPub, ecPriv := pkcs11.NewKeyPairObjects([]byte{0x02}, "EC-P256", ecKey, defaultFlags...)

	// 3. Ed25519 key pair (CKM_EDDSA).
	_, edPrivKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	edPub, edPriv := pkcs11.NewKeyPairObjects([]byte{0x03}, "Ed25519", edPrivKey, defaultFlags...)

	// 4. X25519 key pair (CKM_ECDH1_DERIVE).
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	xPub, xPriv := pkcs11.NewKeyPairObjects([]byte{0x04}, "X25519", nil, append([]pkcs11.KeyOption{pkcs11.WithECDH(xKey)}, defaultFlags...)...)

	// 5. ML-KEM-768 key pair (PKCS#11 v3.2 C_EncapsulateKey / C_DecapsulateKey).
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	kemPub, kemPriv := pkcs11.NewMLKEMKeyPairObjects(
		[]byte{0x05}, "ML-KEM-768", pkcs11.ParamMLKEM768,
		dk.EncapsulationKey().Bytes(), dk,
		defaultFlags...,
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
// [pkcs11.PINManager], [pkcs11.KeyGenerator], [pkcs11.ObjectManager],
// [pkcs11.AttributeSetter], and [pkcs11.ObjectCopier].
type Session struct {
	mu          sync.Mutex
	token       *Token
	rw          bool
	loggedIn    bool
	userType    pkcs11.UserType
	sessionObjs []pkcs11.Object
	nextSessID  uint64
}

func (s *Session) authState() (loggedIn bool, user pkcs11.UserType) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loggedIn, s.userType
}

// Close implements [pkcs11.Session].
func (s *Session) Close() error { return nil }

// Objects implements [pkcs11.Session], reloading persisted objects from disk and
// hiding CKA_PRIVATE=true objects until logged in.
func (s *Session) Objects() ([]pkcs11.Object, error) {
	authed, _ := s.authState()

	s.token.mu.Lock()
	if err := s.token.reloadLocked(); err != nil {
		s.token.mu.Unlock()
		return nil, err
	}
	tokObjs := cloneObjects(s.token.objects)
	s.token.mu.Unlock()

	s.mu.Lock()
	sessObjs := cloneObjects(s.sessionObjs)
	s.mu.Unlock()

	out := make([]pkcs11.Object, 0, len(tokObjs)+len(sessObjs))
	for _, obj := range tokObjs {
		if !authed && isPrivateObject(obj) {
			continue
		}
		out = append(out, obj)
	}
	for _, obj := range sessObjs {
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
	if s.loggedIn && user != pkcs11.UserContextSpecific {
		s.mu.Unlock()
		return pkcs11.ErrUserAlreadyLoggedIn
	}
	s.mu.Unlock()

	s.token.mu.Lock()
	if err := s.token.reloadLocked(); err != nil {
		s.token.mu.Unlock()
		return err
	}
	var ok bool
	switch user {
	case pkcs11.UserNormal, pkcs11.UserContextSpecific:
		if !s.token.userPINInit || s.token.userPIN == nil {
			s.token.mu.Unlock()
			return pkcs11.ErrUserPINNotInitialized
		}
		ok = verifyPIN(pin, s.token.userPIN)
	case pkcs11.UserSO:
		if s.token.soPIN == nil {
			s.token.mu.Unlock()
			return pkcs11.ErrGeneralError
		}
		ok = verifyPIN(pin, s.token.soPIN)
	default:
		s.token.mu.Unlock()
		return pkcs11.ErrUserTypeInvalid
	}
	s.token.mu.Unlock()

	if !ok {
		return pkcs11.ErrPINIncorrect
	}

	s.mu.Lock()
	s.loggedIn = true
	s.userType = user
	s.mu.Unlock()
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

// InitPIN implements [pkcs11.PINManager], hashing pin and persisting it to disk.
func (s *Session) InitPIN(pin []byte) error {
	authed, user := s.authState()
	if !authed || user != pkcs11.UserSO {
		return pkcs11.ErrUserNotLoggedIn
	}
	if len(pin) < 4 || len(pin) > 64 {
		return pkcs11.ErrPINLenRange
	}
	hashed, err := hashPIN(pin)
	if err != nil {
		return err
	}

	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return err
	}
	oldPIN, oldInit := s.token.userPIN, s.token.userPINInit
	s.token.userPIN = hashed
	s.token.userPINInit = true
	if err := s.token.saveLocked(); err != nil {
		s.token.userPIN, s.token.userPINInit = oldPIN, oldInit
		return err
	}
	return nil
}

// SetPIN implements [pkcs11.PINManager], persisting updated PIN hashes to disk.
func (s *Session) SetPIN(oldPIN, newPIN []byte) error {
	if len(newPIN) < 4 || len(newPIN) > 64 {
		return pkcs11.ErrPINLenRange
	}
	authed, user := s.authState()
	isSO := authed && user == pkcs11.UserSO

	newHash, err := hashPIN(newPIN)
	if err != nil {
		return err
	}

	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return err
	}

	oldUserPIN, oldSOPIN := s.token.userPIN, s.token.soPIN
	if isSO {
		if !verifyPIN(oldPIN, s.token.soPIN) {
			return pkcs11.ErrPINIncorrect
		}
		s.token.soPIN = newHash
	} else {
		if !s.token.userPINInit || s.token.userPIN == nil {
			return pkcs11.ErrUserPINNotInitialized
		}
		if !verifyPIN(oldPIN, s.token.userPIN) {
			return pkcs11.ErrPINIncorrect
		}
		s.token.userPIN = newHash
	}

	if err := s.token.saveLocked(); err != nil {
		s.token.userPIN, s.token.soPIN = oldUserPIN, oldSOPIN
		return err
	}
	return nil
}

// GenerateKeyPair implements [pkcs11.KeyGenerator], persisting CKA_TOKEN=true
// key pairs to disk across process restarts.
func (s *Session) GenerateKeyPair(mech pkcs11.Mechanism, pubTemplate, privTemplate []pkcs11.Attribute) (pkcs11.Object, pkcs11.Object, error) {
	authed, _ := s.authState()
	if !authed {
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrUserNotLoggedIn
	}

	id := findAttrBytes(privTemplate, pubTemplate, pkcs11.AttrID)
	label := string(findAttrBytes(privTemplate, pubTemplate, pkcs11.AttrLabel))
	isToken := findAttrBool(privTemplate, pubTemplate, pkcs11.AttrToken, true)
	if isToken && !s.rw {
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrSessionReadOnly
	}
	isPrivate := findAttrBool(privTemplate, pubTemplate, pkcs11.AttrPrivate, true)
	isModifiable := findAttrBool(privTemplate, pubTemplate, pkcs11.AttrModifiable, true)
	isCopyable := findAttrBool(privTemplate, pubTemplate, pkcs11.AttrCopyable, true)
	isDestroyable := findAttrBool(privTemplate, pubTemplate, pkcs11.AttrDestroyable, true)

	// Perform expensive key generation outside the token mutex.
	type generatedKind int
	const (
		genRSA generatedKind = iota + 1
		genECDSA
		genEd25519
		genX25519
		genMLKEM768
		genMLKEM1024
		genMLDSA
	)
	var (
		kind     generatedKind
		rsaKey   *rsa.PrivateKey
		ecKey    *ecdsa.PrivateKey
		edKey    ed25519.PrivateKey
		xKey     *ecdh.PrivateKey
		dk768    *mlkem.DecapsulationKey768
		dk1024   *mlkem.DecapsulationKey1024
		mldsaKey *mldsa.PrivateKey
		mldsaPS  pkcs11.ParameterSet
	)

	switch mech.Type {
	case pkcs11.MechRSAKeyPairGen:
		bits := 2048
		if v, ok := findAttrUlong(pubTemplate, pkcs11.AttrModulusBits); ok {
			bits = int(v)
		}
		if bits < 2048 || bits > 4096 {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		kind, rsaKey = genRSA, k

	case pkcs11.MechECKeyPairGen:
		curve, err := curveFromTemplate(pubTemplate)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, err
		}
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		kind, ecKey = genECDSA, k

	case pkcs11.MechECEdwardsKeyPairGen:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		kind, edKey = genEd25519, k

	case pkcs11.MechECMontgomeryKeyPairGn:
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		kind, xKey = genX25519, k

	case pkcs11.MechMLKEMKeyPairGen:
		ps := pkcs11.ParamMLKEM768
		if v, ok := findAttrUlong(pubTemplate, pkcs11.AttrParameterSet); ok {
			ps = pkcs11.ParameterSet(v)
		}
		switch ps {
		case pkcs11.ParamMLKEM768:
			k, err := mlkem.GenerateKey768()
			if err != nil {
				return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
			}
			kind, dk768 = genMLKEM768, k
		case pkcs11.ParamMLKEM1024:
			k, err := mlkem.GenerateKey1024()
			if err != nil {
				return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
			}
			kind, dk1024 = genMLKEM1024, k
		default:
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}

	case pkcs11.MechMLDSAKeyPairGen:
		ps := pkcs11.ParamMLDSA65
		if v, ok := findAttrUlong(pubTemplate, pkcs11.AttrParameterSet); ok {
			ps = pkcs11.ParameterSet(v)
		}
		params, ok := mldsaParamsFromSet(ps)
		if !ok {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrTemplateInconsistent
		}
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrGeneralError
		}
		kind, mldsaKey, mldsaPS = genMLDSA, k, ps

	default:
		return pkcs11.Object{}, pkcs11.Object{}, pkcs11.ErrMechanismInvalid
	}

	buildPair := func(keyID []byte, keyLabel string) (pkcs11.Object, pkcs11.Object) {
		opts := []pkcs11.KeyOption{
			pkcs11.WithToken(isToken),
			pkcs11.WithPrivate(isPrivate),
			pkcs11.WithLocal(true),
			pkcs11.WithModifiable(isModifiable),
			pkcs11.WithCopyable(isCopyable),
			pkcs11.WithDestroyable(isDestroyable),
		}
		switch kind {
		case genRSA:
			return pkcs11.NewKeyPairObjects(keyID, keyLabel, rsaKey, opts...)
		case genECDSA:
			return pkcs11.NewKeyPairObjects(keyID, keyLabel, ecKey, opts...)
		case genEd25519:
			return pkcs11.NewKeyPairObjects(keyID, keyLabel, edKey, opts...)
		case genX25519:
			return pkcs11.NewKeyPairObjects(keyID, keyLabel, nil, append(opts, pkcs11.WithECDH(xKey))...)
		case genMLKEM768:
			return pkcs11.NewMLKEMKeyPairObjects(keyID, keyLabel, pkcs11.ParamMLKEM768, dk768.EncapsulationKey().Bytes(), dk768, opts...)
		case genMLKEM1024:
			return pkcs11.NewMLKEMKeyPairObjects(keyID, keyLabel, pkcs11.ParamMLKEM1024, dk1024.EncapsulationKey().Bytes(), dk1024, opts...)
		case genMLDSA:
			return pkcs11.NewMLDSAKeyPairObjects(keyID, keyLabel, mldsaPS, mldsaKey.PublicKey().Bytes(), mldsaSigner{mldsaKey}, opts...)
		default:
			return pkcs11.Object{}, pkcs11.Object{}
		}
	}

	if !isToken {
		s.mu.Lock()
		if len(id) == 0 {
			s.nextSessID++
			id = []byte{byte(s.nextSessID >> 8), byte(s.nextSessID)}
		}
		if label == "" {
			label = fmt.Sprintf("key-%x", id)
		}
		pubObj, privObj := buildPair(id, label)
		pubObj.UniqueKey = fmt.Sprintf("sess:%p:pub:%s", s, pubObj.UniqueKey)
		privObj.UniqueKey = fmt.Sprintf("sess:%p:priv:%s", s, privObj.UniqueKey)
		s.sessionObjs = append(s.sessionObjs, cloneObject(pubObj), cloneObject(privObj))
		s.mu.Unlock()
		return pubObj, privObj, nil
	}

	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return pkcs11.Object{}, pkcs11.Object{}, err
	}
	oldObjs := s.token.objects
	oldNextID := s.token.nextID
	s.token.objects = cloneObjects(s.token.objects)

	if len(id) == 0 {
		s.token.nextID++
		id = []byte{byte(s.token.nextID >> 8), byte(s.token.nextID)}
	}
	if label == "" {
		label = fmt.Sprintf("key-%x", id)
	}
	pubObj, privObj := buildPair(id, label)
	pubObj.UniqueKey = s.token.ensureUniqueKeyLocked(pubObj.UniqueKey)
	privObj.UniqueKey = s.token.ensureUniqueKeyLocked(privObj.UniqueKey)
	s.token.objects = append(s.token.objects, cloneObject(pubObj), cloneObject(privObj))

	if err := s.token.saveLocked(); err != nil {
		s.token.objects = oldObjs
		s.token.nextID = oldNextID
		return pkcs11.Object{}, pkcs11.Object{}, err
	}
	return pubObj, privObj, nil
}

// CreateObject implements [pkcs11.ObjectManager], persisting CKA_TOKEN=true
// objects to disk and keeping CKA_TOKEN=false objects scoped to the session.
func (s *Session) CreateObject(template []pkcs11.Attribute) (pkcs11.Object, error) {
	isToken := findAttrBool(template, nil, pkcs11.AttrToken, s.rw)
	if isToken && !s.rw {
		return pkcs11.Object{}, pkcs11.ErrSessionReadOnly
	}
	authed, _ := s.authState()
	if findAttrBool(template, nil, pkcs11.AttrPrivate, false) && !authed {
		return pkcs11.Object{}, pkcs11.ErrUserNotLoggedIn
	}

	obj, err := buildObjectFromTemplate(template, isToken)
	if err != nil {
		return pkcs11.Object{}, err
	}

	if !isToken {
		s.mu.Lock()
		s.nextSessID++
		obj.UniqueKey = fmt.Sprintf("sess:%p:raw:%d", s, s.nextSessID)
		s.sessionObjs = append(s.sessionObjs, cloneObject(obj))
		s.mu.Unlock()
		return obj, nil
	}

	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return pkcs11.Object{}, err
	}
	oldObjs := s.token.objects
	oldNextID := s.token.nextID
	s.token.objects = cloneObjects(s.token.objects)

	s.token.nextID++
	obj.UniqueKey = s.token.ensureUniqueKeyLocked(fmt.Sprintf("raw:%d", s.token.nextID))
	s.token.objects = append(s.token.objects, cloneObject(obj))
	if err := s.token.saveLocked(); err != nil {
		s.token.objects = oldObjs
		s.token.nextID = oldNextID
		return pkcs11.Object{}, err
	}
	return obj, nil
}

// DestroyObject implements [pkcs11.ObjectManager], removing session or token
// objects (and persisting deletions to disk).
func (s *Session) DestroyObject(obj pkcs11.Object) error {
	s.mu.Lock()
	if idx := slices.IndexFunc(s.sessionObjs, func(o pkcs11.Object) bool {
		return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
	}); idx >= 0 {
		if !isDestroyableObject(s.sessionObjs[idx]) {
			s.mu.Unlock()
			return pkcs11.ErrActionProhibited
		}
		s.sessionObjs = slices.Delete(s.sessionObjs, idx, idx+1)
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	if !s.rw {
		return pkcs11.ErrSessionReadOnly
	}
	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return err
	}
	idx := slices.IndexFunc(s.token.objects, func(o pkcs11.Object) bool {
		return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
	})
	if idx < 0 {
		return pkcs11.ErrObjectHandleInvalid
	}
	if !isDestroyableObject(s.token.objects[idx]) {
		return pkcs11.ErrActionProhibited
	}
	oldObjs := s.token.objects
	s.token.objects = slices.Delete(cloneObjects(s.token.objects), idx, idx+1)
	if err := s.token.saveLocked(); err != nil {
		s.token.objects = oldObjs
		return err
	}
	return nil
}

// SetAttributeValue implements [pkcs11.AttributeSetter], validating mutability
// and persisting modified token objects to disk.
func (s *Session) SetAttributeValue(obj pkcs11.Object, template []pkcs11.Attribute) error {
	for _, a := range template {
		if isImmutableAttr(a.Type) || obj.SensitiveAttributes[a.Type] {
			return pkcs11.ErrAttributeReadOnly
		}
	}

	s.mu.Lock()
	if idx := slices.IndexFunc(s.sessionObjs, func(o pkcs11.Object) bool {
		return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
	}); idx >= 0 {
		if !isModifiableObject(s.sessionObjs[idx]) {
			s.mu.Unlock()
			return pkcs11.ErrAttributeReadOnly
		}
		for _, a := range template {
			s.sessionObjs[idx].SetAttr(pkcs11.AttrBytes(a.Type, a.Value))
		}
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	if !s.rw {
		return pkcs11.ErrSessionReadOnly
	}
	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return err
	}
	idx := slices.IndexFunc(s.token.objects, func(o pkcs11.Object) bool {
		return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
	})
	if idx < 0 {
		return pkcs11.ErrObjectHandleInvalid
	}
	if !isModifiableObject(s.token.objects[idx]) {
		return pkcs11.ErrAttributeReadOnly
	}
	oldObjs := s.token.objects
	s.token.objects = cloneObjects(s.token.objects)
	for _, a := range template {
		s.token.objects[idx].SetAttr(pkcs11.AttrBytes(a.Type, a.Value))
	}
	if err := s.token.saveLocked(); err != nil {
		s.token.objects = oldObjs
		return err
	}
	return nil
}

// CopyObject implements [pkcs11.ObjectCopier], cloning copyable objects into
// session or persistent token storage.
func (s *Session) CopyObject(obj pkcs11.Object, template []pkcs11.Attribute) (pkcs11.Object, error) {
	for _, a := range template {
		if a.Type == pkcs11.AttrClass || a.Type == pkcs11.AttrKeyType {
			return pkcs11.Object{}, pkcs11.ErrAttributeReadOnly
		}
	}

	var src pkcs11.Object
	var found bool

	s.mu.Lock()
	if idx := slices.IndexFunc(s.sessionObjs, func(o pkcs11.Object) bool {
		return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
	}); idx >= 0 {
		src = cloneObject(s.sessionObjs[idx])
		found = true
	}
	s.mu.Unlock()

	if !found {
		s.token.mu.Lock()
		if err := s.token.reloadLocked(); err != nil {
			s.token.mu.Unlock()
			return pkcs11.Object{}, err
		}
		if idx := slices.IndexFunc(s.token.objects, func(o pkcs11.Object) bool {
			return o.UniqueKey != "" && o.UniqueKey == obj.UniqueKey
		}); idx >= 0 {
			src = cloneObject(s.token.objects[idx])
			found = true
		}
		s.token.mu.Unlock()
	}
	if !found {
		return pkcs11.Object{}, pkcs11.ErrObjectHandleInvalid
	}
	if !isCopyableObject(src) {
		return pkcs11.Object{}, pkcs11.ErrActionProhibited
	}

	destToken := findAttrBool(template, nil, pkcs11.AttrToken, findAttrBool(src.Attributes, nil, pkcs11.AttrToken, false))
	if destToken && !s.rw {
		return pkcs11.Object{}, pkcs11.ErrSessionReadOnly
	}
	authed, _ := s.authState()
	if findAttrBool(template, nil, pkcs11.AttrPrivate, findAttrBool(src.Attributes, nil, pkcs11.AttrPrivate, false)) && !authed {
		return pkcs11.Object{}, pkcs11.ErrUserNotLoggedIn
	}

	cp := cloneObject(src)
	for _, a := range template {
		cp.SetAttr(pkcs11.AttrBytes(a.Type, a.Value))
	}
	cp.SetAttr(pkcs11.AttrBool(pkcs11.AttrToken, destToken))

	if !destToken {
		s.mu.Lock()
		s.nextSessID++
		cp.UniqueKey = fmt.Sprintf("sess:%p:copy:%d", s, s.nextSessID)
		s.sessionObjs = append(s.sessionObjs, cloneObject(cp))
		s.mu.Unlock()
		return cp, nil
	}

	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	if err := s.token.reloadLocked(); err != nil {
		return pkcs11.Object{}, err
	}
	oldObjs := s.token.objects
	oldNextID := s.token.nextID
	s.token.objects = cloneObjects(s.token.objects)

	s.token.nextID++
	cp.UniqueKey = s.token.ensureUniqueKeyLocked(fmt.Sprintf("%s:copy:%d", src.UniqueKey, s.token.nextID))
	s.token.objects = append(s.token.objects, cloneObject(cp))
	if err := s.token.saveLocked(); err != nil {
		s.token.objects = oldObjs
		s.token.nextID = oldNextID
		return pkcs11.Object{}, err
	}
	return cp, nil
}

func isModifiableObject(o pkcs11.Object) bool {
	v, ok := o.EffectiveAttr(pkcs11.AttrModifiable)
	return ok && len(v) == 1 && v[0] != 0
}

func isCopyableObject(o pkcs11.Object) bool {
	v, ok := o.EffectiveAttr(pkcs11.AttrCopyable)
	return ok && len(v) == 1 && v[0] != 0
}

func isDestroyableObject(o pkcs11.Object) bool {
	v, ok := o.EffectiveAttr(pkcs11.AttrDestroyable)
	return ok && len(v) == 1 && v[0] != 0
}

func isImmutableAttr(t pkcs11.AttributeType) bool {
	switch t {
	case pkcs11.AttrClass,
		pkcs11.AttrKeyType,
		pkcs11.AttrToken,
		pkcs11.AttrUniqueID,
		pkcs11.AttrLocal,
		pkcs11.AttrKeyGenMechanism,
		pkcs11.AttrAlwaysSensitive,
		pkcs11.AttrNeverExtractable:
		return true
	default:
		return false
	}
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
	oidCurveP256    = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384    = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidCurveP521    = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidCurveEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidCurveX25519  = asn1.ObjectIdentifier{1, 3, 101, 110}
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
