package pkcs11_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/smartcard-go/pkcs11"
	"github.com/smartcard-go/pkcs11/filetoken"
)

func newTestModule(t *testing.T) (*pkcs11.Module, uint64) {
	t.Helper()
	p, err := filetoken.NewProvider(filetoken.WithDir(t.TempDir()))
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	m := pkcs11.NewModule(p)
	if err := m.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(func() { _ = m.Finalize() })

	slots, err := m.GetSlotList(true)
	if err != nil || len(slots) != 1 {
		t.Fatalf("GetSlotList(true) = %v, %v", slots, err)
	}
	hSess, err := m.OpenSession(slots[0], pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	return m, hSess
}

func findOne(t *testing.T, m *pkcs11.Module, hSess uint64, tmpl ...pkcs11.Attribute) uint64 {
	t.Helper()
	if err := m.FindObjectsInit(hSess, tmpl); err != nil {
		t.Fatalf("FindObjectsInit: %v", err)
	}
	objs, err := m.FindObjects(hSess, 10)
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

func TestLifecycleAndDiscovery(t *testing.T) {
	p, err := filetoken.NewProvider(filetoken.WithDir(t.TempDir()))
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	m := pkcs11.NewModule(p)

	if _, err := m.GetInfo(); !errors.Is(err, pkcs11.ErrCryptokiNotInitialized) {
		t.Fatalf("GetInfo before Initialize = %v, want ErrCryptokiNotInitialized", err)
	}
	if err := m.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if err := m.Initialize(); !errors.Is(err, pkcs11.ErrCryptokiAlreadyInitialized) {
		t.Fatalf("second Initialize = %v, want ErrCryptokiAlreadyInitialized", err)
	}

	info, err := m.GetInfo()
	if err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	if info.ManufacturerID != "smartcard-go" {
		t.Fatalf("ManufacturerID = %q", info.ManufacturerID)
	}

	slots, err := m.GetSlotList(true)
	if err != nil || len(slots) != 1 {
		t.Fatalf("GetSlotList: %v, %v", slots, err)
	}
	sInfo, err := m.GetSlotInfo(slots[0])
	if err != nil || sInfo.Flags&pkcs11.SlotTokenPresent == 0 {
		t.Fatalf("GetSlotInfo: %+v, %v", sInfo, err)
	}
	tInfo, err := m.GetTokenInfo(slots[0])
	if err != nil || tInfo.Label != "smartcard-go filetoken" {
		t.Fatalf("GetTokenInfo: %+v, %v", tInfo, err)
	}

	mechs, err := m.GetMechanismList(slots[0])
	if err != nil || len(mechs) == 0 {
		t.Fatalf("GetMechanismList: %d, %v", len(mechs), err)
	}
	mi, err := m.GetMechanismInfo(slots[0], pkcs11.MechMLKEM)
	if err != nil || mi.Flags&pkcs11.MechFlagEncapsulate == 0 {
		t.Fatalf("GetMechanismInfo(ML-KEM): %+v, %v", mi, err)
	}

	if err := m.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if err := m.Finalize(); !errors.Is(err, pkcs11.ErrCryptokiNotInitialized) {
		t.Fatalf("second Finalize = %v", err)
	}
}

func TestPINAndObjectVisibility(t *testing.T) {
	m, hSess := newTestModule(t)

	// Private keys must be hidden before Login.
	if err := m.FindObjectsInit(hSess, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
	}); err != nil {
		t.Fatal(err)
	}
	privs, err := m.FindObjects(hSess, 10)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.FindObjectsFinal(hSess)
	if len(privs) != 0 {
		t.Fatalf("found %d private keys before login, want 0", len(privs))
	}

	// Wrong PIN must fail.
	if err := m.Login(hSess, pkcs11.UserNormal, []byte("wrong")); !errors.Is(err, pkcs11.ErrPINIncorrect) {
		t.Fatalf("Login(wrong) = %v, want ErrPINIncorrect", err)
	}

	// Correct PIN reveals private keys.
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatalf("Login: %v", err)
	}
	si, err := m.GetSessionInfo(hSess)
	if err != nil || si.State != pkcs11.StateRWUserFunctions {
		t.Fatalf("GetSessionInfo = %+v, %v", si, err)
	}

	hPriv := findOne(t, m, hSess,
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
		pkcs11.AttrString(pkcs11.AttrLabel, "RSA-2048"),
	)

	// Querying a valid attribute alongside a sensitive one must return ErrAttributeSensitive
	// while still populating the valid attribute.
	attrs, err := m.GetAttributeValue(hSess, hPriv, []pkcs11.AttributeType{
		pkcs11.AttrLabel,
		pkcs11.AttrValue,
	})
	if !errors.Is(err, pkcs11.ErrAttributeSensitive) {
		t.Fatalf("GetAttributeValue err = %v, want ErrAttributeSensitive", err)
	}
	if string(attrs[0].Value) != "RSA-2048" || attrs[0].Unavailable {
		t.Fatalf("attrs[0] = %+v, want RSA-2048", attrs[0])
	}
	if !attrs[1].Unavailable {
		t.Fatalf("expected CKA_VALUE to be marked unavailable")
	}

	// Change user PIN and re-login with new PIN.
	if err := m.SetPIN(hSess, []byte(filetoken.DefaultUserPIN), []byte("654321")); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}
	if err := m.Logout(hSess); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if err := m.Login(hSess, pkcs11.UserNormal, []byte("654321")); err != nil {
		t.Fatalf("Login with new PIN: %v", err)
	}
}

func TestDigestAndTwoPassSizing(t *testing.T) {
	m, hSess := newTestModule(t)
	msg := []byte("hello pkcs11 v3.2")
	want := sha256.Sum256(msg)

	// Single-part with two-pass buffer sizing (NULL -> too small -> exact).
	if err := m.DigestInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechSHA256}); err != nil {
		t.Fatal(err)
	}
	if _, need, err := m.DigestBuf(hSess, msg, -1); err != nil || need != 32 {
		t.Fatalf("DigestBuf(-1) = %d, %v", need, err)
	}
	if _, need, err := m.DigestBuf(hSess, msg, 16); !errors.Is(err, pkcs11.ErrBufferTooSmall) || need != 32 {
		t.Fatalf("DigestBuf(16) = %d, %v", need, err)
	}
	got, need, err := m.DigestBuf(hSess, msg, 32)
	if err != nil || need != 32 || !bytes.Equal(got, want[:]) {
		t.Fatalf("DigestBuf(32) = %x (%d), %v", got, need, err)
	}

	// Multi-part digest.
	if err := m.DigestInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechSHA256}); err != nil {
		t.Fatal(err)
	}
	if err := m.DigestUpdate(hSess, msg[:5]); err != nil {
		t.Fatal(err)
	}
	if err := m.DigestUpdate(hSess, msg[5:]); err != nil {
		t.Fatal(err)
	}
	got2, err := m.DigestFinal(hSess)
	if err != nil || !bytes.Equal(got2, want[:]) {
		t.Fatalf("DigestFinal = %x, %v", got2, err)
	}

	// SessionCancel clears active operation.
	if err := m.DigestInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechSHA256}); err != nil {
		t.Fatal(err)
	}
	if err := m.SessionCancel(hSess, uint64(pkcs11.MechFlagDigest)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.DigestFinal(hSess); !errors.Is(err, pkcs11.ErrOperationNotInitialized) {
		t.Fatalf("DigestFinal after SessionCancel = %v, want ErrOperationNotInitialized", err)
	}
}

func TestRSASignVerifyAndOAEP(t *testing.T) {
	m, hSess := newTestModule(t)
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	hPub := findOne(t, m, hSess,
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)),
		pkcs11.AttrString(pkcs11.AttrLabel, "RSA-2048"),
	)
	hPriv := findOne(t, m, hSess,
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)),
		pkcs11.AttrString(pkcs11.AttrLabel, "RSA-2048"),
	)

	msg := []byte("sign me with RSA-2048")

	// 1. CKM_SHA256_RSA_PKCS multi-part sign + verify.
	mech := pkcs11.Mechanism{Type: pkcs11.MechSHA256RSAPKCS}
	if err := m.SignInit(hSess, mech, hPriv); err != nil {
		t.Fatal(err)
	}
	if err := m.SignUpdate(hSess, msg[:8]); err != nil {
		t.Fatal(err)
	}
	if err := m.SignUpdate(hSess, msg[8:]); err != nil {
		t.Fatal(err)
	}
	sig, err := m.SignFinal(hSess)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyInit(hSess, mech, hPub); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(hSess, msg, sig); err != nil {
		t.Fatalf("Verify(SHA256_RSA_PKCS): %v", err)
	}

	// 2. CKM_SHA256_RSA_PKCS_PSS sign + verify.
	pssMech := pkcs11.Mechanism{
		Type: pkcs11.MechSHA256RSAPKCSPSS,
		Parameter: &pkcs11.PSSParams{
			HashAlg: pkcs11.MechSHA256,
			MGF:     pkcs11.MGF1SHA256,
			SaltLen: 32,
		},
	}
	if err := m.SignInit(hSess, pssMech, hPriv); err != nil {
		t.Fatal(err)
	}
	pssSig, err := m.Sign(hSess, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyInit(hSess, pssMech, hPub); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(hSess, msg, pssSig); err != nil {
		t.Fatalf("Verify(SHA256_RSA_PKCS_PSS): %v", err)
	}

	// 3. CKM_RSA_PKCS_OAEP encrypt + decrypt round-trip with label.
	oaepMech := pkcs11.Mechanism{
		Type: pkcs11.MechRSAPKCSOAEP,
		Parameter: &pkcs11.OAEPParams{
			HashAlg: pkcs11.MechSHA256,
			MGF:     pkcs11.MGF1SHA256,
			Label:   []byte("test-label"),
		},
	}
	plaintext := []byte("top secret payload")
	if err := m.EncryptInit(hSess, oaepMech, hPub); err != nil {
		t.Fatal(err)
	}
	ct, err := m.Encrypt(hSess, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DecryptInit(hSess, oaepMech, hPriv); err != nil {
		t.Fatal(err)
	}
	pt, err := m.Decrypt(hSess, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("OAEP decrypted = %q, want %q", pt, plaintext)
	}
}

func TestECDSAAndEdDSA(t *testing.T) {
	m, hSess := newTestModule(t)
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	// ECDSA P-256 with CKM_ECDSA_SHA256 + two-pass sizing.
	ecPub := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "EC-P256"))
	ecPriv := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "EC-P256"))
	msg := []byte("ecdsa message")
	ecMech := pkcs11.Mechanism{Type: pkcs11.MechECDSASHA256}
	if err := m.SignInit(hSess, ecMech, ecPriv); err != nil {
		t.Fatal(err)
	}
	_, need, err := m.SignBuf(hSess, msg, -1)
	if err != nil || need != 64 {
		t.Fatalf("SignBuf(-1) = %d, %v (want 64)", need, err)
	}
	sig, _, err := m.SignBuf(hSess, msg, need)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyInit(hSess, ecMech, ecPub); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(hSess, msg, sig); err != nil {
		t.Fatalf("ECDSA Verify: %v", err)
	}

	// Ed25519 with CKM_EDDSA.
	edPub := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "Ed25519"))
	edPriv := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "Ed25519"))
	edMech := pkcs11.Mechanism{Type: pkcs11.MechEdDSA}
	if err := m.SignInit(hSess, edMech, edPriv); err != nil {
		t.Fatal(err)
	}
	edSig, err := m.Sign(hSess, msg)
	if err != nil || len(edSig) != 64 {
		t.Fatalf("Ed25519 Sign = %d bytes, %v", len(edSig), err)
	}
	if err := m.VerifyInit(hSess, edMech, edPub); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(hSess, msg, edSig); err != nil {
		t.Fatalf("Ed25519 Verify: %v", err)
	}
}

func TestECDHAndMLKEM(t *testing.T) {
	m, hSess := newTestModule(t)
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	// 1. X25519 ECDH1_DERIVE.
	xPubH := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "X25519"))
	xPrivH := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "X25519"))

	res, err := m.GetAttributeValue(hSess, xPubH, []pkcs11.AttributeType{pkcs11.AttrECPoint})
	if err != nil {
		t.Fatal(err)
	}
	var tokenRawPub []byte
	if _, err := asn1.Unmarshal(res[0].Value, &tokenRawPub); err != nil {
		t.Fatalf("unmarshal CKA_EC_POINT: %v", err)
	}
	tokenECDHPub, err := ecdh.X25519().NewPublicKey(tokenRawPub)
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wantShared, err := peerPriv.ECDH(tokenECDHPub)
	if err != nil {
		t.Fatal(err)
	}

	hSecret, err := m.DeriveKey(hSess, pkcs11.Mechanism{
		Type: pkcs11.MechECDH1Derive,
		Parameter: &pkcs11.ECDHParams{
			KDF:        pkcs11.KDFNull,
			PublicData: peerPriv.PublicKey().Bytes(),
		},
	}, xPrivH, []pkcs11.Attribute{
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	})
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	gotShared, err := m.GetAttributeValue(hSess, hSecret, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil || !bytes.Equal(gotShared[0].Value, wantShared) {
		t.Fatalf("ECDH shared secret mismatch: err=%v", err)
	}

	// 2. PKCS#11 v3.2 ML-KEM-768 EncapsulateKey + DecapsulateKey.
	kemPubH := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "ML-KEM-768"))
	kemPrivH := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "ML-KEM-768"))

	kemMech := pkcs11.Mechanism{Type: pkcs11.MechMLKEM}
	ctSize, err := m.EncapsulateKeySize(hSess, kemMech, kemPubH)
	if err != nil || ctSize != 1088 {
		t.Fatalf("EncapsulateKeySize = %d, %v (want 1088)", ctSize, err)
	}
	secTmpl := []pkcs11.Attribute{
		pkcs11.AttrBool(pkcs11.AttrExtractable, true),
		pkcs11.AttrBool(pkcs11.AttrSensitive, false),
	}
	ct, hEncapKey, err := m.EncapsulateKey(hSess, kemMech, kemPubH, secTmpl)
	if err != nil || len(ct) != 1088 {
		t.Fatalf("EncapsulateKey: len=%d, err=%v", len(ct), err)
	}
	hDecapKey, err := m.DecapsulateKey(hSess, kemMech, kemPrivH, secTmpl, ct)
	if err != nil {
		t.Fatalf("DecapsulateKey: %v", err)
	}
	ss1, err := m.GetAttributeValue(hSess, hEncapKey, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := m.GetAttributeValue(hSess, hDecapKey, []pkcs11.AttributeType{pkcs11.AttrValue})
	if err != nil {
		t.Fatal(err)
	}
	if len(ss1[0].Value) != 32 || !bytes.Equal(ss1[0].Value, ss2[0].Value) {
		t.Fatalf("ML-KEM shared secret mismatch: %x vs %x", ss1[0].Value, ss2[0].Value)
	}
}

func TestGenerateKeyPairAndObjectLifecycle(t *testing.T) {
	m, hSess := newTestModule(t)
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	// Generate ML-KEM-1024 key pair and run Encapsulate + Decapsulate.
	hPub, hPriv, err := m.GenerateKeyPair(hSess,
		pkcs11.Mechanism{Type: pkcs11.MechMLKEMKeyPairGen},
		[]pkcs11.Attribute{
			pkcs11.AttrUlong(pkcs11.AttrParameterSet, uint64(pkcs11.ParamMLKEM1024)),
			pkcs11.AttrString(pkcs11.AttrLabel, "gen-mlkem1024"),
		},
		[]pkcs11.Attribute{
			pkcs11.AttrString(pkcs11.AttrLabel, "gen-mlkem1024"),
		},
	)
	if err != nil {
		t.Fatalf("GenerateKeyPair(ML-KEM-1024): %v", err)
	}
	ct, hK1, err := m.EncapsulateKey(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, hPub, nil)
	if err != nil || len(ct) != 1568 {
		t.Fatalf("EncapsulateKey(ML-KEM-1024): len=%d, err=%v", len(ct), err)
	}
	hK2, err := m.DecapsulateKey(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLKEM}, hPriv, nil, ct)
	if err != nil {
		t.Fatalf("DecapsulateKey(ML-KEM-1024): %v", err)
	}
	v1, _ := m.GetAttributeValue(hSess, hK1, []pkcs11.AttributeType{pkcs11.AttrValue})
	v2, _ := m.GetAttributeValue(hSess, hK2, []pkcs11.AttributeType{pkcs11.AttrValue})
	if !bytes.Equal(v1[0].Value, v2[0].Value) {
		t.Fatalf("ML-KEM-1024 shared secrets do not match")
	}

	// CreateObject + DestroyObject.
	hData, err := m.CreateObject(hSess, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "custom-note"),
		pkcs11.AttrBytes(pkcs11.AttrValue, []byte("hello")),
	})
	if err != nil {
		t.Fatalf("CreateObject: %v", err)
	}
	if err := m.DestroyObject(hSess, hData); err != nil {
		t.Fatalf("DestroyObject: %v", err)
	}
	if _, err := m.GetAttributeValue(hSess, hData, []pkcs11.AttributeType{pkcs11.AttrValue}); !errors.Is(err, pkcs11.ErrObjectHandleInvalid) {
		t.Fatalf("GetAttributeValue after destroy = %v, want ErrObjectHandleInvalid", err)
	}

	// GenerateRandom.
	rnd := make([]byte, 32)
	if err := m.GenerateRandom(hSess, rnd); err != nil {
		t.Fatalf("GenerateRandom: %v", err)
	}
	if bytes.Equal(rnd, make([]byte, 32)) {
		t.Fatalf("GenerateRandom returned all zeros")
	}

	// On-token generated key must report CKA_LOCAL=true, CKA_ALWAYS_SENSITIVE=true, CKA_NEVER_EXTRACTABLE=true.
	locRes, err := m.GetAttributeValue(hSess, hPriv, []pkcs11.AttributeType{
		pkcs11.AttrLocal,
		pkcs11.AttrAlwaysSensitive,
		pkcs11.AttrNeverExtractable,
	})
	if err != nil {
		t.Fatalf("GetAttributeValue(generated flags): %v", err)
	}
	if len(locRes[0].Value) != 1 || locRes[0].Value[0] != 1 ||
		len(locRes[1].Value) != 1 || locRes[1].Value[0] != 1 ||
		len(locRes[2].Value) != 1 || locRes[2].Value[0] != 1 {
		t.Fatalf("unexpected generated flags: %+v", locRes)
	}
}

func TestClassDefaultAttributesNoInvalidType(t *testing.T) {
	m, hSess := newTestModule(t)
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatal(err)
	}

	certH := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)), pkcs11.AttrString(pkcs11.AttrLabel, "RSA-2048"))
	certAttrs, err := m.GetAttributeValue(hSess, certH, []pkcs11.AttributeType{
		pkcs11.AttrTrusted, pkcs11.AttrCertificateCategory, pkcs11.AttrJavaMIDPSecurityDomain,
		pkcs11.AttrURL, pkcs11.AttrCheckValue, pkcs11.AttrPublicKeyInfo,
		pkcs11.AttrNameHashAlgorithm, pkcs11.AttrModifiable, pkcs11.AttrCopyable, pkcs11.AttrDestroyable,
	})
	if err != nil {
		t.Fatalf("certificate default attributes returned error: %v (%+v)", err, certAttrs)
	}
	if len(certAttrs[4].Value) != 3 || len(certAttrs[5].Value) == 0 {
		t.Fatalf("expected 3-byte checkValue (%x) and non-empty SPKI (%d bytes)", certAttrs[4].Value, len(certAttrs[5].Value))
	}

	// Verify all attributes queried by pkcs11-tool -O succeed on every seeded public key.
	pubQuery := []pkcs11.AttributeType{
		pkcs11.AttrLabel, pkcs11.AttrID, pkcs11.AttrKeyType,
		pkcs11.AttrEncrypt, pkcs11.AttrVerify, pkcs11.AttrVerifyRecover,
		pkcs11.AttrWrap, pkcs11.AttrDerive, pkcs11.AttrLocal, pkcs11.AttrKeyGenMechanism,
		pkcs11.AttrTrusted, pkcs11.AttrEncapsulate, pkcs11.AttrModifiable,
		pkcs11.AttrCopyable, pkcs11.AttrDestroyable, pkcs11.AttrPublicKeyInfo,
	}
	for _, label := range []string{"RSA-2048", "EC-P256", "Ed25519", "X25519", "ML-KEM-768"} {
		hPub := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, label))
		got, err := m.GetAttributeValue(hSess, hPub, pubQuery)
		if err != nil {
			t.Fatalf("%s public key GetAttributeValue error: %v (%+v)", label, err, got)
		}
	}

	// Verify private key defaults (pkcs11-tool --login -O).
	privQuery := []pkcs11.AttributeType{
		pkcs11.AttrLabel, pkcs11.AttrID, pkcs11.AttrKeyType,
		pkcs11.AttrDecrypt, pkcs11.AttrSign, pkcs11.AttrSignRecover,
		pkcs11.AttrUnwrap, pkcs11.AttrDerive, pkcs11.AttrLocal,
		pkcs11.AttrSensitive, pkcs11.AttrExtractable,
		pkcs11.AttrAlwaysSensitive, pkcs11.AttrNeverExtractable,
		pkcs11.AttrWrapWithTrusted, pkcs11.AttrAlwaysAuthenticate, pkcs11.AttrDecapsulate,
	}
	for _, label := range []string{"RSA-2048", "EC-P256", "Ed25519", "X25519", "ML-KEM-768"} {
		hPriv := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, label))
		got, err := m.GetAttributeValue(hSess, hPriv, privQuery)
		if err != nil {
			t.Fatalf("%s private key GetAttributeValue error: %v (%+v)", label, err, got)
		}
	}

	// Cross-class attribute (CKA_MODULUS on certificate) still cleanly reports ErrAttributeTypeInvalid.
	hCert := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)), pkcs11.AttrString(pkcs11.AttrLabel, "RSA-2048"))
	if _, err := m.GetAttributeValue(hSess, hCert, []pkcs11.AttributeType{pkcs11.AttrModulus}); !errors.Is(err, pkcs11.ErrAttributeTypeInvalid) {
		t.Fatalf("CKA_MODULUS on cert = %v, want ErrAttributeTypeInvalid", err)
	}
}

type minimalProvider struct {
	pkcs11.BaseProvider
	slot       *minimalSlot
	eventCalls int
}

func (p *minimalProvider) Slots(bool) ([]pkcs11.Slot, error) { return []pkcs11.Slot{p.slot}, nil }
func (p *minimalProvider) WaitForSlotEvent(dontBlock bool) (uint64, error) {
	p.eventCalls++
	if dontBlock {
		return 9, nil
	}
	return 0, pkcs11.ErrFunctionNotSupported
}

type minimalSlot struct {
	pkcs11.BaseSlot
	tok *minimalToken
}

func (s *minimalSlot) Token() (pkcs11.Token, error) { return s.tok, nil }

type minimalToken struct {
	pkcs11.BaseToken
	objs []pkcs11.Object
}

func (t *minimalToken) OpenSession(rw bool) (pkcs11.Session, error) {
	return &minimalSession{tok: t, rw: rw}, nil
}

type minimalSession struct {
	pkcs11.BaseSession
	tok *minimalToken
	rw  bool
}

func (s *minimalSession) Objects() ([]pkcs11.Object, error) { return s.tok.objs, nil }
func (s *minimalSession) GetAttribute(_ pkcs11.Object, typ pkcs11.AttributeType) ([]byte, bool, error) {
	if typ == pkcs11.AttrURL {
		return []byte("https://smartcard-go.dev/custom"), true, nil
	}
	return nil, false, nil
}
func (s *minimalSession) GetObjectSize(obj pkcs11.Object) (uint64, error) { return 4242, nil }
func (s *minimalSession) SetAttributeValue(_ pkcs11.Object, template []pkcs11.Attribute) error {
	if len(template) > 0 && template[0].Type == pkcs11.AttrLabel {
		s.tok.objs[0].SetAttr(template[0])
	}
	return nil
}

type bareProvider struct {
	pkcs11.BaseProvider
	slot *bareSlot
}

func (p *bareProvider) Slots(bool) ([]pkcs11.Slot, error) { return []pkcs11.Slot{p.slot}, nil }

type bareSlot struct {
	pkcs11.BaseSlot
	tok *bareToken
}

func (s *bareSlot) Token() (pkcs11.Token, error) { return s.tok, nil }

type bareToken struct{ pkcs11.BaseToken }

func (t *bareToken) OpenSession(bool) (pkcs11.Session, error) { return pkcs11.BaseSession{}, nil }

type noAttrSetterProvider struct {
	pkcs11.BaseProvider
	slot *noAttrSetterSlot
}

func (p *noAttrSetterProvider) Slots(bool) ([]pkcs11.Slot, error) { return []pkcs11.Slot{p.slot}, nil }

type noAttrSetterSlot struct {
	pkcs11.BaseSlot
	tok *noAttrSetterToken
}

func (s *noAttrSetterSlot) Token() (pkcs11.Token, error) { return s.tok, nil }

type noAttrSetterToken struct {
	pkcs11.BaseToken
	objs []pkcs11.Object
}

func (t *noAttrSetterToken) OpenSession(bool) (pkcs11.Session, error) {
	return &noAttrSetterSession{tok: t}, nil
}

type noAttrSetterSession struct {
	pkcs11.BaseSession
	tok *noAttrSetterToken
}

func (s *noAttrSetterSession) Objects() ([]pkcs11.Object, error) { return s.tok.objs, nil }

func (s *noAttrSetterSession) CreateObject(tmpl []pkcs11.Attribute) (pkcs11.Object, error) {
	obj := pkcs11.NewRawObject(tmpl...)
	obj.UniqueKey = "ro-fallback"
	s.tok.objs = append(s.tok.objs, obj)
	return obj, nil
}

func (s *noAttrSetterSession) DestroyObject(pkcs11.Object) error { return nil }

func TestSDKDefaultsAndOverrides(t *testing.T) {
	// 1. Test filetoken live session counts + non-modifiable rejection + WaitForSlotEvent default + SDK AttributeSetter fallback.
	m, hSess := newTestModule(t)
	tokInfo, err := m.GetTokenInfo(0)
	if err != nil || tokInfo.SessionCount != 1 || tokInfo.RWSessionCount != 1 {
		t.Fatalf("GetTokenInfo live session counts = %+v, err=%v", tokInfo, err)
	}
	if _, err := m.WaitForSlotEvent(pkcs11.WaitDontBlock); !errors.Is(err, pkcs11.ErrNoEvent) {
		t.Fatalf("WaitForSlotEvent(dontBlock) = %v, want ErrNoEvent", err)
	}
	if _, err := m.WaitForSlotEvent(0); !errors.Is(err, pkcs11.ErrFunctionNotSupported) {
		t.Fatalf("WaitForSlotEvent(block) = %v, want ErrFunctionNotSupported", err)
	}
	hTokObj, err := m.CreateObject(hSess, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "tok-obj-ro"),
		pkcs11.AttrBool(pkcs11.AttrModifiable, false),
	})
	if err != nil {
		t.Fatalf("CreateObject(filetoken): %v", err)
	}
	if err := m.SetAttributeValue(hSess, hTokObj, []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "nope")}); !errors.Is(err, pkcs11.ErrAttributeReadOnly) {
		t.Fatalf("SetAttributeValue on non-modifiable filetoken object = %v, want ErrAttributeReadOnly", err)
	}

	mNoAS := pkcs11.NewModule(&noAttrSetterProvider{
		slot: &noAttrSetterSlot{
			BaseSlot: pkcs11.BaseSlot{SlotID: 0, Flags: pkcs11.SlotTokenPresent},
			tok:      &noAttrSetterToken{},
		},
	})
	if err := mNoAS.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mNoAS.Finalize() }()
	sNoAS, err := mNoAS.OpenSession(0, pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatal(err)
	}
	hNoASObj, err := mNoAS.CreateObject(sNoAS, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "no-setter"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mNoAS.SetAttributeValue(sNoAS, hNoASObj, []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "nope")}); !errors.Is(err, pkcs11.ErrAttributeReadOnly) {
		t.Fatalf("SetAttributeValue without AttributeSetter = %v, want ErrAttributeReadOnly", err)
	}

	// 2. Test pure Base* provider with zero overrides: default CreateObject -> GetObjectSize -> SetAttributeValue -> CopyObject.
	mBare := pkcs11.NewModule(&bareProvider{
		slot: &bareSlot{
			BaseSlot: pkcs11.BaseSlot{SlotID: 0, Flags: pkcs11.SlotTokenPresent},
			tok:      &bareToken{},
		},
	})
	if err := mBare.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mBare.Finalize() }()
	hBareSess, err := mBare.OpenSession(0, pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatal(err)
	}
	hObj, err := mBare.CreateObject(hBareSess, []pkcs11.Attribute{
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "initial"),
		pkcs11.AttrBytes(pkcs11.AttrValue, []byte("payload")),
	})
	if err != nil {
		t.Fatalf("CreateObject: %v", err)
	}
	sz, err := mBare.GetObjectSize(hBareSess, hObj)
	if err != nil || sz == 0 {
		t.Fatalf("GetObjectSize = (%d, %v)", sz, err)
	}
	if err := mBare.SetAttributeValue(hBareSess, hObj, []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "updated")}); err != nil {
		t.Fatalf("SetAttributeValue: %v", err)
	}
	lblRes, err := mBare.GetAttributeValue(hBareSess, hObj, []pkcs11.AttributeType{pkcs11.AttrLabel})
	if err != nil || string(lblRes[0].Value) != "updated" {
		t.Fatalf("updated AttrLabel = %+v, err=%v", lblRes, err)
	}
	hCopy, err := mBare.CopyObject(hBareSess, hObj, []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "copied")})
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}
	copyRes, err := mBare.GetAttributeValue(hBareSess, hCopy, []pkcs11.AttributeType{pkcs11.AttrLabel})
	if err != nil || string(copyRes[0].Value) != "copied" {
		t.Fatalf("copied AttrLabel = %+v, err=%v", copyRes, err)
	}

	// 3. Test Base* embeddable structs, SDK-level CKA_PRIVATE gating, and overrides.
	privObj := pkcs11.NewRawObject(
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)),
		pkcs11.AttrBool(pkcs11.AttrPrivate, true),
		pkcs11.AttrString(pkcs11.AttrLabel, "hidden-until-login"),
	)
	pubObj := pkcs11.NewRawObject(
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrString(pkcs11.AttrLabel, "visible-always"),
	)
	tok := &minimalToken{
		BaseToken: pkcs11.BaseToken{Label: "Minimal", Flags: pkcs11.TokenLoginRequired | pkcs11.TokenInitialized},
		objs:      []pkcs11.Object{pubObj, privObj},
	}
	prov := &minimalProvider{
		slot: &minimalSlot{BaseSlot: pkcs11.BaseSlot{SlotID: 0, Flags: pkcs11.SlotTokenPresent}, tok: tok},
	}
	m2 := pkcs11.NewModule(prov)
	if err := m2.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m2.Finalize() }()

	if id, err := m2.WaitForSlotEvent(pkcs11.WaitDontBlock); err != nil || id != 9 || prov.eventCalls != 1 {
		t.Fatalf("WaitForSlotEvent override = (%d, %v, calls=%d)", id, err, prov.eventCalls)
	}
	s2, err := m2.OpenSession(0, pkcs11.SessionSerialSession|pkcs11.SessionRWSession)
	if err != nil {
		t.Fatal(err)
	}

	// Before login, Module automatically hides CKA_PRIVATE=true object.
	if err := m2.FindObjectsInit(s2, nil); err != nil {
		t.Fatal(err)
	}
	pre, _ := m2.FindObjects(s2, 10)
	_ = m2.FindObjectsFinal(s2)
	if len(pre) != 1 {
		t.Fatalf("before Login expected 1 public object, got %d", len(pre))
	}

	// Override GetAttributeValue (AttrURL) and GetObjectSize.
	if sz2, err := m2.GetObjectSize(s2, pre[0]); err != nil || sz2 != 4242 {
		t.Fatalf("GetObjectSize override = (%d, %v), want 4242", sz2, err)
	}
	if err := m2.SetAttributeValue(s2, pre[0], []pkcs11.Attribute{pkcs11.AttrString(pkcs11.AttrLabel, "set-via-hook")}); err != nil {
		t.Fatalf("SetAttributeValue override: %v", err)
	}

	// Default Login succeeds even without Authenticator when TokenLoginRequired is set, revealing private object.
	if err := m2.Login(s2, pkcs11.UserNormal, nil); err != nil {
		t.Fatal(err)
	}
	if err := m2.FindObjectsInit(s2, nil); err != nil {
		t.Fatal(err)
	}
	post, _ := m2.FindObjects(s2, 10)
	_ = m2.FindObjectsFinal(s2)
	if len(post) != 2 {
		t.Fatalf("after Login expected 2 objects, got %d", len(post))
	}
	urlRes, err := m2.GetAttributeValue(s2, post[1], []pkcs11.AttributeType{pkcs11.AttrURL})
	if err != nil || string(urlRes[0].Value) != "https://smartcard-go.dev/custom" {
		t.Fatalf("AttributeResolver AttrURL = %+v, err=%v", urlRes, err)
	}
}

type mldsaCtxSigner struct {
	*mldsa.PrivateKey
}

func (s mldsaCtxSigner) SignWithContext(msg, ctx []byte) ([]byte, error) {
	return s.Sign(nil, msg, &mldsa.Options{Context: string(ctx)})
}

func assertPrintableASCII(t *testing.T, label string, b []byte) {
	t.Helper()
	if len(b) == 0 {
		t.Fatalf("%s is empty", label)
	}
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			t.Fatalf("%s contains non-printable byte 0x%02x at %d (%q)", label, c, i, b)
		}
	}
}

func TestMLDSAVerifyAndHexUniqueID(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	id := []byte{0x9a}
	idHex := hex.EncodeToString(id)
	pubObj, privObj := pkcs11.NewMLDSAKeyPairObjects(
		id,
		"ML-DSA-65",
		pkcs11.ParamMLDSA65,
		sk.PublicKey().Bytes(),
		mldsaCtxSigner{sk},
	)

	m := pkcs11.NewModule(&minimalProvider{
		slot: &minimalSlot{
			BaseSlot: pkcs11.BaseSlot{SlotID: 0, Flags: pkcs11.SlotTokenPresent},
			tok:      &minimalToken{objs: []pkcs11.Object{pubObj, privObj}},
		},
	})
	if err := m.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Finalize() }()

	hSess, err := m.OpenSession(0, pkcs11.SessionSerialSession)
	if err != nil {
		t.Fatal(err)
	}

	hPub := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPublicKey)), pkcs11.AttrString(pkcs11.AttrLabel, "ML-DSA-65"))
	hPriv := findOne(t, m, hSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey)), pkcs11.AttrString(pkcs11.AttrLabel, "ML-DSA-65"))

	// Printable hex UniqueKey / CKA_UNIQUE_ID checks.
	pubUIDRes, err := m.GetAttributeValue(hSess, hPub, []pkcs11.AttributeType{pkcs11.AttrUniqueID})
	if err != nil {
		t.Fatalf("pub AttrUniqueID: %v", err)
	}
	privUIDRes, err := m.GetAttributeValue(hSess, hPriv, []pkcs11.AttributeType{pkcs11.AttrUniqueID})
	if err != nil {
		t.Fatalf("priv AttrUniqueID: %v", err)
	}
	assertPrintableASCII(t, "pub UniqueID", pubUIDRes[0].Value)
	assertPrintableASCII(t, "priv UniqueID", privUIDRes[0].Value)
	if !strings.Contains(string(pubUIDRes[0].Value), idHex) || !strings.Contains(string(privUIDRes[0].Value), idHex) {
		t.Fatalf("UniqueIDs missing hex id %q: pub=%q priv=%q", idHex, pubUIDRes[0].Value, privUIDRes[0].Value)
	}
	if bytes.Equal(pubUIDRes[0].Value, privUIDRes[0].Value) {
		t.Fatalf("pub and priv UniqueID collided: %q", pubUIDRes[0].Value)
	}

	// Verify certificate object UniqueID in filetoken uses "cert:<hex>:" too.
	mMem, hMemSess := newTestModule(t)
	hCert := findOne(t, mMem, hMemSess, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)), pkcs11.AttrString(pkcs11.AttrLabel, "RSA-2048"))
	certUIDRes, err := mMem.GetAttributeValue(hMemSess, hCert, []pkcs11.AttributeType{pkcs11.AttrUniqueID})
	if err != nil {
		t.Fatalf("cert AttrUniqueID: %v", err)
	}
	assertPrintableASCII(t, "cert UniqueID", certUIDRes[0].Value)
	if !strings.HasPrefix(string(certUIDRes[0].Value), "cert:01:") {
		t.Fatalf("cert UniqueID = %q, want prefix \"cert:01:\"", certUIDRes[0].Value)
	}

	msg := []byte("fips-204-ml-dsa-verification")

	// 1. Plain CKM_ML_DSA sign + verify.
	if err := m.SignInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLDSA}, hPriv); err != nil {
		t.Fatalf("SignInit(plain): %v", err)
	}
	sigPlain, err := m.Sign(hSess, msg)
	if err != nil {
		t.Fatalf("Sign(plain): %v", err)
	}
	if err := m.VerifyInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLDSA}, hPub); err != nil {
		t.Fatalf("VerifyInit(plain): %v", err)
	}
	if err := m.Verify(hSess, msg, sigPlain); err != nil {
		t.Fatalf("Verify(plain): %v", err)
	}

	// Tampered signature must yield ErrSignatureInvalid.
	tampered := bytes.Clone(sigPlain)
	tampered[0] ^= 0xff
	if err := m.VerifyInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLDSA}, hPub); err != nil {
		t.Fatalf("VerifyInit(tampered): %v", err)
	}
	if err := m.Verify(hSess, msg, tampered); !errors.Is(err, pkcs11.ErrSignatureInvalid) {
		t.Fatalf("Verify(tampered) = %v, want ErrSignatureInvalid", err)
	}

	// 2. CKM_ML_DSA with SignAdditionalContext.
	ctxParam := &pkcs11.SignAdditionalContext{Context: []byte("smartcard-go-ctx")}
	if err := m.SignInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLDSA, Parameter: ctxParam}, hPriv); err != nil {
		t.Fatalf("SignInit(ctx): %v", err)
	}
	sigCtx, err := m.Sign(hSess, msg)
	if err != nil {
		t.Fatalf("Sign(ctx): %v", err)
	}
	if err := m.VerifyInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLDSA, Parameter: ctxParam}, hPub); err != nil {
		t.Fatalf("VerifyInit(ctx): %v", err)
	}
	if err := m.Verify(hSess, msg, sigCtx); err != nil {
		t.Fatalf("Verify(ctx): %v", err)
	}
	// Mismatched context must fail verification.
	if err := m.VerifyInit(hSess, pkcs11.Mechanism{Type: pkcs11.MechMLDSA}, hPub); err != nil {
		t.Fatalf("VerifyInit(wrong ctx): %v", err)
	}
	if err := m.Verify(hSess, msg, sigCtx); !errors.Is(err, pkcs11.ErrSignatureInvalid) {
		t.Fatalf("Verify(wrong ctx) = %v, want ErrSignatureInvalid", err)
	}
}

