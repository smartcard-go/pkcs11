package filetoken_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/pkcs11"
	"github.com/smartcard-go/pkcs11/filetoken"
)

func openModule(t *testing.T, dir string, opts ...filetoken.Option) (*pkcs11.Module, *filetoken.Provider) {
	t.Helper()
	allOpts := append([]filetoken.Option{filetoken.WithDir(dir)}, opts...)
	p, err := filetoken.NewProvider(allOpts...)
	if err != nil {
		t.Fatalf("NewProvider(%s): %v", dir, err)
	}
	m := pkcs11.NewModule(p)
	if err := m.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(func() { _ = m.Finalize() })
	return m, p
}

func openRWSession(t *testing.T, m *pkcs11.Module) uint64 {
	t.Helper()
	hSess, err := m.OpenSession(0, pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	return hSess
}

func findOne(t *testing.T, m *pkcs11.Module, hSess uint64, tmpl ...pkcs11.Attribute) uint64 {
	t.Helper()
	if err := m.FindObjectsInit(hSess, tmpl); err != nil {
		t.Fatalf("FindObjectsInit: %v", err)
	}
	objs, err := m.FindObjects(hSess, 20)
	if err != nil {
		t.Fatalf("FindObjects: %v", err)
	}
	if err := m.FindObjectsFinal(hSess); err != nil {
		t.Fatalf("FindObjectsFinal: %v", err)
	}
	if len(objs) != 1 {
		t.Fatalf("expected 1 object, got %d", len(objs))
	}
	return objs[0]
}

func findAll(t *testing.T, m *pkcs11.Module, hSess uint64, tmpl ...pkcs11.Attribute) []uint64 {
	t.Helper()
	if err := m.FindObjectsInit(hSess, tmpl); err != nil {
		t.Fatalf("FindObjectsInit: %v", err)
	}
	objs, err := m.FindObjects(hSess, 100)
	if err != nil {
		t.Fatalf("FindObjects: %v", err)
	}
	if err := m.FindObjectsFinal(hSess); err != nil {
		t.Fatalf("FindObjectsFinal: %v", err)
	}
	return objs
}

func TestDefaultDirOverride(t *testing.T) {
	want := filepath.Join(t.TempDir(), "custom-store")
	t.Setenv(filetoken.EnvDir, want)
	got, err := filetoken.DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if got != want {
		t.Fatalf("DefaultDir = %q, want %q", got, want)
	}
}

func TestSeededKeysAndReloadPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tok")

	// Session 1: create token, sign with seeded keys, encapsulate with ML-KEM-768.
	m1, p1 := openModule(t, dir)
	if p1.Dir() != dir {
		t.Fatalf("Provider.Dir = %q, want %q", p1.Dir(), dir)
	}
	statePath := filepath.Join(dir, "token.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", statePath, err)
	}
	if strings.Contains(string(raw), filetoken.DefaultUserPIN) || strings.Contains(string(raw), filetoken.DefaultSOPIN) {
		t.Fatalf("token.json leaked plaintext default PINs")
	}
	if runtime.GOOS != "windows" {
		if di, err := os.Stat(dir); err == nil && di.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %o, want 0700", di.Mode().Perm())
		}
		if fi, err := os.Stat(statePath); err == nil && fi.Mode().Perm() != 0o600 {
			t.Fatalf("token.json perm = %o, want 0600", fi.Mode().Perm())
		}
	}

	s1 := openRWSession(t, m1)
	if err := m1.Login(s1, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}
	msg := []byte("seeded persistence message")

	hECPriv1 := findOne(t, m1, s1, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "EC-P256"))
	hECPub1 := findOne(t, m1, s1, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "EC-P256"))
	spki1, err := m1.GetAttributeValue(s1, hECPub1, []pkcs11.AttributeType{pkcs11.AttrPublicKeyInfo})
	if err != nil {
		t.Fatal(err)
	}
	if err := m1.SignInit(s1, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, hECPriv1); err != nil {
		t.Fatal(err)
	}
	sig1, err := m1.Sign(s1, msg)
	if err != nil {
		t.Fatal(err)
	}

	hKEMPub1 := findOne(t, m1, s1, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "ML-KEM-768"))
	secTmpl := []pkcs11.Attribute{
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	}
	ct, hSS1, err := m1.EncapsulateKey(s1, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, hKEMPub1, secTmpl)
	if err != nil {
		t.Fatal(err)
	}
	ss1Res, err := m1.GetAttributeValue(s1, hSS1, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil {
		t.Fatal(err)
	}
	_ = m1.Finalize()

	// Session 2: reopen from disk; verify keys did NOT regenerate and work identically.
	m2, _ := openModule(t, dir)
	s2 := openRWSession(t, m2)
	if err := m2.Login(s2, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	hECPub2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "EC-P256"))
	spki2, err := m2.GetAttributeValue(s2, hECPub2, []pkcs11.AttributeType{pkcs11.AttrPublicKeyInfo})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(spki1[0].Value, spki2[0].Value) {
		t.Fatalf("seeded EC-P256 key regenerated across reload")
	}
	if err := m2.VerifyInit(s2, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, hECPub2); err != nil {
		t.Fatal(err)
	}
	if err := m2.Verify(s2, msg, sig1); err != nil {
		t.Fatalf("Verify after reload failed: %v", err)
	}

	hKEMPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "ML-KEM-768"))
	hSS2, err := m2.DecapsulateKey(s2, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, hKEMPriv2, secTmpl, ct)
	if err != nil {
		t.Fatal(err)
	}
	ss2Res, err := m2.GetAttributeValue(s2, hSS2, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss1Res[0].Value, ss2Res[0].Value) {
		t.Fatalf("ML-KEM-768 decapsulation mismatch after reload")
	}
}

func TestGenerateKeyPairPersistenceAcrossRestarts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tok")
	oidP384, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 34})
	secTmpl := []pkcs11.Attribute{
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	}

	// Process 1: generate RSA-2048, EC-P384, Ed25519, X25519, ML-KEM-1024, ML-DSA-65.
	m1, _ := openModule(t, dir, filetoken.WithoutSeedKeys())
	s1 := openRWSession(t, m1)
	if err := m1.Login(s1, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	gen := func(mech pkcs11.Mechanism, extraPub []pkcs11.Attribute, label string) (uint64, uint64) {
		pubTmpl := append([]pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, label)}, extraPub...)
		privTmpl := []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, label)}
		hPub, hPriv, err := m1.GenerateKeyPair(s1, mech, pubTmpl, privTmpl)
		if err != nil {
			t.Fatalf("GenerateKeyPair(%s): %v", label, err)
		}
		return hPub, hPriv
	}

	_, hRSAPriv1 := gen(pkcs11.Mechanism{Type: pkcs11.MechRSAKeyPairGen}, nil, "p-rsa")
	_, hP384Priv1 := gen(pkcs11.Mechanism{Type: pkcs11.MechECKeyPairGen}, []pkcs11.Attribute{pkcs11.AttrBytes(pkcs11.AttrECParams, oidP384)}, "p-ec384")
	_, hEdPriv1 := gen(pkcs11.Mechanism{Type: pkcs11.MechECEdwardsKeyPairGen}, nil, "p-ed25519")
	gen(pkcs11.Mechanism{Type: pkcs11.MechECMontgomeryKeyPairGn}, nil, "p-x25519")
	hKEMPub1, _ := gen(pkcs11.Mechanism{Type: pkcs11.MechMLKEMKeyPairGen}, []pkcs11.Attribute{pkcs11.AttrUlong(pkcs11.AttrParameterSet, uint64(pkcs11.ParamMLKEM1024))}, "p-mlkem1024")
	_, hMLDSAPriv1 := gen(pkcs11.Mechanism{Type: pkcs11.MechMLDSAKeyPairGen}, []pkcs11.Attribute{pkcs11.AttrUlong(pkcs11.AttrParameterSet, uint64(pkcs11.ParamMLDSA65))}, "p-mldsa65")

	// Also generate a session-only key pair (CKA_TOKEN=false) that must NOT persist.
	if _, _, err := m1.GenerateKeyPair(s1, pkcs11.Mechanism{Type: pkcs11.MechECEdwardsKeyPairGen},
		[]pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "ephemeral-ed"), pkcs11.AttrBool(pkcs11.AttrToken, false)},
		[]pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "ephemeral-ed"), pkcs11.AttrBool(pkcs11.AttrToken, false)},
	); err != nil {
		t.Fatalf("GenerateKeyPair(ephemeral): %v", err)
	}

	msg := []byte("cross-restart signature")
	signWith := func(mech pkcs11.Mechanism, hKey uint64) []byte {
		if err := m1.SignInit(s1, mech, hKey); err != nil {
			t.Fatalf("SignInit: %v", err)
		}
		sig, err := m1.Sign(s1, msg)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return sig
	}
	sigRSA := signWith(pkcs11.Mechanism{Type: pkcs11.MechSHA256RSAPKCS}, hRSAPriv1)
	sigP384 := signWith(pkcs11.Mechanism{Type: pkcs11.MechECDSASHA384}, hP384Priv1)
	sigEd := signWith(pkcs11.Mechanism{Type: pkcs11.MechEdDSA}, hEdPriv1)
	ctxParam := &pkcs11.SignAdditionalContext{Context: []byte("persist-ctx")}
	sigMLDSA := signWith(pkcs11.Mechanism{Type: pkcs11.MechMLDSA, Parameter: ctxParam}, hMLDSAPriv1)

	ctKEM, hKEMSS1, err := m1.EncapsulateKey(s1, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, hKEMPub1, secTmpl)
	if err != nil {
		t.Fatal(err)
	}
	ss1, _ := m1.GetAttributeValue(s1, hKEMSS1, []pkcs11.AttributeType{pkcs11.AttrValue})
	_ = m1.Finalize()

	// Process 2: reopen and exercise all persisted key pairs.
	m2, _ := openModule(t, dir)
	s2 := openRWSession(t, m2)
	if err := m2.Login(s2, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	if got := findAll(t, m2, s2, pkcs11.AttrString(pkcs11.AttrLabel, "ephemeral-ed")); len(got) != 0 {
		t.Fatalf("ephemeral CKA_TOKEN=false key pair persisted across restart")
	}

	verifyWith := func(mech pkcs11.Mechanism, label string, sig []byte) {
		hPub := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, label))
		if err := m2.VerifyInit(s2, mech, hPub); err != nil {
			t.Fatalf("VerifyInit(%s): %v", label, err)
		}
		if err := m2.Verify(s2, msg, sig); err != nil {
			t.Fatalf("Verify(%s) after restart failed: %v", label, err)
		}
	}
	verifyWith(pkcs11.Mechanism{Type: pkcs11.MechSHA256RSAPKCS}, "p-rsa", sigRSA)
	verifyWith(pkcs11.Mechanism{Type: pkcs11.MechECDSASHA384}, "p-ec384", sigP384)
	verifyWith(pkcs11.Mechanism{Type: pkcs11.MechEdDSA}, "p-ed25519", sigEd)
	verifyWith(pkcs11.Mechanism{Type: pkcs11.MechMLDSA, Parameter: ctxParam}, "p-mldsa65", sigMLDSA)

	// Verify ML-KEM-1024 decapsulation using reloaded private key.
	hKEMPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "p-mlkem1024"))
	hKEMSS2, err := m2.DecapsulateKey(s2, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, hKEMPriv2, secTmpl, ctKEM)
	if err != nil {
		t.Fatal(err)
	}
	ss2, _ := m2.GetAttributeValue(s2, hKEMSS2, []pkcs11.AttributeType{pkcs11.AttrValue})
	if !bytes.Equal(ss1[0].Value, ss2[0].Value) {
		t.Fatalf("ML-KEM-1024 decapsulate mismatch after reload")
	}

	// Verify X25519 ECDH derivation with persisted private key + public key.
	hXPub2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "p-x25519"))
	hXPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "p-x25519"))
	ecPtRes, _ := m2.GetAttributeValue(s2, hXPub2, []pkcs11.AttributeType{pkcs11.AttrECPoint})
	var xRaw []byte
	_, _ = asn1.Unmarshal(ecPtRes[0].Value, &xRaw)
	tokXPub, err := ecdh.X25519().NewPublicKey(xRaw)
	if err != nil {
		t.Fatal(err)
	}
	peerX, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wantX, _ := peerX.ECDH(tokXPub)
	hDerived, err := m2.DeriveKey(s2, pkcs11.Mechanism{
		Type:      pkcs11.MechECDH1Derive,
		Parameter: &pkcs11.ECDHParams{KDF: pkcs11.KDFNull, PublicData: peerX.PublicKey().Bytes()},
	}, hXPriv2, secTmpl)
	if err != nil {
		t.Fatalf("DeriveKey(p-x25519): %v", err)
	}
	gotX, _ := m2.GetAttributeValue(s2, hDerived, []pkcs11.AttributeType{pkcs11.AttrValue})
	if !bytes.Equal(gotX[0].Value, wantX) {
		t.Fatalf("X25519 derived secret mismatch after reload")
	}
}

func TestCreateObjectPersistenceAndPrivateImport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tok")
	m1, _ := openModule(t, dir, filetoken.WithoutSeedKeys())
	s1 := openRWSession(t, m1)
	if err := m1.Login(s1, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	// 1. ClassData.
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "app-config"),
		pkcs11.AttrBytes(pkcs11.AttrValue, []byte("persistent-data-payload")),
	}); err != nil {
		t.Fatalf("CreateObject(data): %v", err)
	}

	// 2. ClassCertificate + RSA private key + RSA public key.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now().UTC()
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "imported-rsa"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "imported-rsa"},
	}, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)),
		pkcs11.AttrUlong(pkcs11.AttrCertificateType, uint64(pkcs11.CertX509)),
		pkcs11.AttrString(pkcs11.AttrLabel, "imp-cert"),
		pkcs11.AttrBytes(pkcs11.AttrID, []byte{0x11}),
		pkcs11.AttrBytes(pkcs11.AttrValue, certDER),
	}); err != nil {
		t.Fatalf("CreateObject(cert): %v", err)
	}
	eBytes := big.NewInt(int64(rk.E)).Bytes()
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)),
		pkcs11.AttrUlong(pkcs11.AttrKeyType, uint64(pkcs11.KeyRSA)),
		pkcs11.AttrString(pkcs11.AttrLabel, "imp-rsa"),
		pkcs11.AttrBytes(pkcs11.AttrModulus, rk.N.Bytes()),
		pkcs11.AttrBytes(pkcs11.AttrPublicExponent, eBytes),
	}); err != nil {
		t.Fatalf("CreateObject(rsa pub): %v", err)
	}
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
		pkcs11.AttrUlong(pkcs11.AttrKeyType, uint64(pkcs11.KeyRSA)),
		pkcs11.AttrBool(pkcs11.AttrPrivate, true),
		pkcs11.AttrString(pkcs11.AttrLabel, "imp-rsa"),
		pkcs11.AttrBytes(pkcs11.AttrModulus, rk.N.Bytes()),
		pkcs11.AttrBytes(pkcs11.AttrPublicExponent, eBytes),
		pkcs11.AttrBytes(pkcs11.AttrPrivateExponent, rk.D.Bytes()),
		pkcs11.AttrBytes(pkcs11.AttrPrime1, rk.Primes[0].Bytes()),
		pkcs11.AttrBytes(pkcs11.AttrPrime2, rk.Primes[1].Bytes()),
	}); err != nil {
		t.Fatalf("CreateObject(rsa priv): %v", err)
	}

	// 3. Imported ECDSA P-256 + Ed25519 + X25519 private keys.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oidP256, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
		pkcs11.AttrUlong(pkcs11.AttrKeyType, uint64(pkcs11.KeyEC)),
		pkcs11.AttrBool(pkcs11.AttrPrivate, true),
		pkcs11.AttrString(pkcs11.AttrLabel, "imp-ec"),
		pkcs11.AttrBytes(pkcs11.AttrECParams, oidP256),
		pkcs11.AttrBytes(pkcs11.AttrValue, ecKey.D.Bytes()),
	}); err != nil {
		t.Fatalf("CreateObject(ec priv): %v", err)
	}

	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
		pkcs11.AttrUlong(pkcs11.AttrKeyType, uint64(pkcs11.KeyECEdwards)),
		pkcs11.AttrBool(pkcs11.AttrPrivate, true),
		pkcs11.AttrString(pkcs11.AttrLabel, "imp-ed"),
		pkcs11.AttrBytes(pkcs11.AttrValue, edPriv.Seed()),
	}); err != nil {
		t.Fatalf("CreateObject(ed priv): %v", err)
	}

	xPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
		pkcs11.AttrUlong(pkcs11.AttrKeyType, uint64(pkcs11.KeyECMontgomery)),
		pkcs11.AttrBool(pkcs11.AttrPrivate, true),
		pkcs11.AttrString(pkcs11.AttrLabel, "imp-x25519"),
		pkcs11.AttrBytes(pkcs11.AttrValue, xPriv.Bytes()),
	}); err != nil {
		t.Fatalf("CreateObject(x25519 priv): %v", err)
	}
	_ = m1.Finalize()

	// Reload in Provider 2 and verify everything.
	m2, _ := openModule(t, dir)
	s2 := openRWSession(t, m2)
	if err := m2.Login(s2, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	hData := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)), pkcs11.AttrString(pkcs11.AttrLabel, "app-config"))
	dVal, err := m2.GetAttributeValue(s2, hData, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil || string(dVal[0].Value) != "persistent-data-payload" {
		t.Fatalf("data object value = %+v, err=%v", dVal, err)
	}

	hCert := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)), pkcs11.AttrString(pkcs11.AttrLabel, "imp-cert"))
	cVal, err := m2.GetAttributeValue(s2, hCert, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil || !bytes.Equal(cVal[0].Value, certDER) {
		t.Fatalf("cert DER mismatch after reload")
	}

	msg := []byte("verify imported keys after restart")
	hRSAPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "imp-rsa"))
	hRSAPub2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "imp-rsa"))
	if _, err := m2.GetAttributeValue(s2, hRSAPriv2, []pkcs11.AttributeType{pkcs11.AttrPrivateExponent}); !errors.Is(err, pkcs11.ErrAttributeSensitive) {
		t.Fatalf("CKA_PRIVATE_EXPONENT = %v, want ErrAttributeSensitive", err)
	}
	if err := m2.SignInit(s2, pkcs11.Mechanism{Type: pkcs11.MechSHA256RSAPKCS}, hRSAPriv2); err != nil {
		t.Fatal(err)
	}
	rsaSig, err := m2.Sign(s2, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.VerifyInit(s2, pkcs11.Mechanism{Type: pkcs11.MechSHA256RSAPKCS}, hRSAPub2); err != nil {
		t.Fatal(err)
	}
	if err := m2.Verify(s2, msg, rsaSig); err != nil {
		t.Fatal(err)
	}

	hECPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "imp-ec"))
	if _, err := m2.GetAttributeValue(s2, hECPriv2, []pkcs11.AttributeType{pkcs11.AttrValue}); !errors.Is(err, pkcs11.ErrAttributeSensitive) {
		t.Fatalf("EC CKA_VALUE = %v, want ErrAttributeSensitive", err)
	}
	if err := m2.SignInit(s2, pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}, hECPriv2); err != nil {
		t.Fatal(err)
	}
	ecSig, err := m2.Sign(s2, msg)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(msg)
	rInt := new(big.Int).SetBytes(ecSig[:32])
	sInt := new(big.Int).SetBytes(ecSig[32:])
	if !ecdsa.Verify(&ecKey.PublicKey, digest[:], rInt, sInt) {
		t.Fatalf("ECDSA signature from imported key failed verification")
	}

	hEdPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "imp-ed"))
	if err := m2.SignInit(s2, pkcs11.Mechanism{Type: pkcs11.MechEdDSA}, hEdPriv2); err != nil {
		t.Fatal(err)
	}
	edSig, err := m2.Sign(s2, msg)
	if err != nil || !ed25519.Verify(edPub, msg, edSig) {
		t.Fatalf("Ed25519 signature from imported key failed")
	}

	hXPriv2 := findOne(t, m2, s2, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "imp-x25519"))
	peer, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wantShared, _ := peer.ECDH(xPriv.PublicKey())
	hSec, err := m2.DeriveKey(s2, pkcs11.Mechanism{
		Type:      pkcs11.MechECDH1Derive,
		Parameter: &pkcs11.ECDHParams{KDF: pkcs11.KDFNull, PublicData: peer.PublicKey().Bytes()},
	}, hXPriv2, []pkcs11.Attribute{pkcs11.AttrBool(pkcs11.AttrExtractable, true), pkcs11.AttrBool(pkcs11.AttrSensitive, false)})
	if err != nil {
		t.Fatal(err)
	}
	gotShared, _ := m2.GetAttributeValue(s2, hSec, []pkcs11.AttributeType{pkcs11.AttrValue})
	if !bytes.Equal(gotShared[0].Value, wantShared) {
		t.Fatalf("X25519 derive mismatch after reload")
	}
}

func TestSetAttributeCopyDestroyAndGuards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tok")
	m1, _ := openModule(t, dir, filetoken.WithoutSeedKeys())
	s1 := openRWSession(t, m1)

	hMutable, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "before"),
		pkcs11.AttrBytes(pkcs11.AttrValue, []byte("v1")),
	})
	if err != nil {
		t.Fatal(err)
	}
	hLocked, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "locked"),
		pkcs11.AttrBool(pkcs11.AttrModifiable, false),
		pkcs11.AttrBool(pkcs11.AttrCopyable, false),
		pkcs11.AttrBool(pkcs11.AttrDestroyable, false),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := m1.SetAttributeValue(s1, hMutable, []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "after")}); err != nil {
		t.Fatalf("SetAttributeValue: %v", err)
	}
	if err := m1.SetAttributeValue(s1, hMutable, []pkcs11.Attribute{pkcs11.AttrBool(pkcs11.AttrToken, false)}); !errors.Is(err, pkcs11.ErrAttributeReadOnly) {
		t.Fatalf("mutating AttrToken = %v, want ErrAttributeReadOnly", err)
	}
	if err := m1.SetAttributeValue(s1, hLocked, []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "nope")}); !errors.Is(err, pkcs11.ErrAttributeReadOnly) {
		t.Fatalf("mutating non-modifiable object = %v, want ErrAttributeReadOnly", err)
	}

	if _, err := m1.CopyObject(s1, hLocked, nil); !errors.Is(err, pkcs11.ErrActionProhibited) {
		t.Fatalf("copying non-copyable object = %v, want ErrActionProhibited", err)
	}
	if err := m1.DestroyObject(s1, hLocked); !errors.Is(err, pkcs11.ErrActionProhibited) {
		t.Fatalf("destroying non-destroyable object = %v, want ErrActionProhibited", err)
	}

	// Token copy persists; session copy does not.
	if _, err := m1.CopyObject(s1, hMutable, []pkcs11.Attribute{
		pkcs11.AttrString(pkcs11.AttrLabel, "copied-tok"),
		pkcs11.AttrBool(pkcs11.AttrToken, true),
	}); err != nil {
		t.Fatalf("CopyObject(token): %v", err)
	}
	if _, err := m1.CopyObject(s1, hMutable, []pkcs11.Attribute{
		pkcs11.AttrString(pkcs11.AttrLabel, "copied-sess"),
		pkcs11.AttrBool(pkcs11.AttrToken, false),
	}); err != nil {
		t.Fatalf("CopyObject(session): %v", err)
	}
	// Create and destroy an object.
	hDel, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "to-delete"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m1.DestroyObject(s1, hDel); err != nil {
		t.Fatalf("DestroyObject: %v", err)
	}
	_ = m1.Finalize()

	m2, _ := openModule(t, dir)
	s2 := openRWSession(t, m2)
	findOne(t, m2, s2, pkcs11.AttrString(pkcs11.AttrLabel, "after"))
	findOne(t, m2, s2, pkcs11.AttrString(pkcs11.AttrLabel, "copied-tok"))
	if got := findAll(t, m2, s2, pkcs11.AttrString(pkcs11.AttrLabel, "copied-sess")); len(got) != 0 {
		t.Fatalf("session copy persisted across restart")
	}
	if got := findAll(t, m2, s2, pkcs11.AttrString(pkcs11.AttrLabel, "to-delete")); len(got) != 0 {
		t.Fatalf("destroyed object still present after restart")
	}
}

func TestPINPersistenceAndInitTokenInitPIN(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tok")

	// 1. SetPIN persists across reload.
	m1, _ := openModule(t, dir)
	s1 := openRWSession(t, m1)
	if err := m1.Login(s1, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}
	if err := m1.SetPIN(s1, []byte(filetoken.DefaultUserPIN), []byte("654321")); err != nil {
		t.Fatal(err)
	}
	_ = m1.Finalize()

	m2, _ := openModule(t, dir)
	s2 := openRWSession(t, m2)
	if err := m2.Login(s2, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); !errors.Is(err, pkcs11.ErrPINIncorrect) {
		t.Fatalf("old PIN after SetPIN = %v, want ErrPINIncorrect", err)
	}
	if err := m2.Login(s2, pkcs11.UserNormal, []byte("654321")); err != nil {
		t.Fatalf("new PIN login failed: %v", err)
	}
	_ = m2.CloseSession(s2)

	// 2. Wrong SO PIN on InitToken fails cleanly without wiping objects.
	if err := m2.InitToken(0, []byte("wrong-so"), "should-fail"); !errors.Is(err, pkcs11.ErrPINIncorrect) {
		t.Fatalf("InitToken(wrong SO) = %v, want ErrPINIncorrect", err)
	}

	// 3. Valid SO PIN on InitToken wipes objects, changes label, clears UserPINInitialized.
	if err := m2.InitToken(0, []byte(filetoken.DefaultSOPIN), "rotated-label"); err != nil {
		t.Fatalf("InitToken: %v", err)
	}
	_ = m2.Finalize()

	m3, _ := openModule(t, dir)
	ti3, err := m3.GetTokenInfo(0)
	if err != nil {
		t.Fatal(err)
	}
	if ti3.Label != "rotated-label" {
		t.Fatalf("label after InitToken = %q, want rotated-label", ti3.Label)
	}
	if ti3.Flags&pkcs11.TokenUserPINInitialized != 0 {
		t.Fatalf("TokenUserPINInitialized set before InitPIN: %#x", ti3.Flags)
	}
	s3 := openRWSession(t, m3)
	if got := findAll(t, m3, s3); len(got) != 0 {
		t.Fatalf("InitToken left %d objects behind, want 0", len(got))
	}
	if err := m3.Login(s3, pkcs11.UserNormal, []byte("654321")); !errors.Is(err, pkcs11.ErrUserPINNotInitialized) {
		t.Fatalf("User login before InitPIN = %v, want ErrUserPINNotInitialized", err)
	}
	if err := m3.Login(s3, pkcs11.UserSO, []byte(filetoken.DefaultSOPIN)); err != nil {
		t.Fatalf("SO login: %v", err)
	}
	if err := m3.InitPIN(s3, []byte("998877")); err != nil {
		t.Fatalf("InitPIN: %v", err)
	}
	_ = m3.Finalize()

	m4, _ := openModule(t, dir)
	ti4, _ := m4.GetTokenInfo(0)
	if ti4.Flags&pkcs11.TokenUserPINInitialized == 0 {
		t.Fatalf("TokenUserPINInitialized missing after InitPIN")
	}
	s4 := openRWSession(t, m4)
	if err := m4.Login(s4, pkcs11.UserNormal, []byte("998877")); err != nil {
		t.Fatalf("login with initialized PIN: %v", err)
	}
}

func TestOverlappingProvidersSyncAndCorruptStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")

	m1, _ := openModule(t, dir, filetoken.WithoutSeedKeys())
	m2, _ := openModule(t, dir)
	s1 := openRWSession(t, m1)
	s2 := openRWSession(t, m2)

	if _, err := m1.CreateObject(s1, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "shared-note"),
		pkcs11.AttrBytes(pkcs11.AttrValue, []byte("live-sync")),
	}); err != nil {
		t.Fatal(err)
	}

	// Second independent Provider observes writes immediately via reloadLocked.
	h2 := findOne(t, m2, s2, pkcs11.AttrString(pkcs11.AttrLabel, "shared-note"))
	res, err := m2.GetAttributeValue(s2, h2, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil || string(res[0].Value) != "live-sync" {
		t.Fatalf("m2 GetAttributeValue = %+v, err=%v", res, err)
	}

	if err := m1.Login(s1, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}
	if err := m1.SetPIN(s1, []byte(filetoken.DefaultUserPIN), []byte("223344")); err != nil {
		t.Fatal(err)
	}
	if err := m2.Login(s2, pkcs11.UserNormal, []byte("223344")); err != nil {
		t.Fatalf("m2 login with updated PIN failed: %v", err)
	}

	// Corrupt store returns error on NewProvider.
	badDir := filepath.Join(t.TempDir(), "corrupt")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "token.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := filetoken.NewProvider(filetoken.WithDir(badDir)); err == nil {
		t.Fatalf("expected error loading corrupt token.json")
	}
}
