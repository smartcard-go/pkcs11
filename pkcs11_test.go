package pkcs11_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/smartcard-go/pkcs11"
	"github.com/smartcard-go/pkcs11/memtoken"
)

func newTestModule(t *testing.T) (*pkcs11.Module, uint64) {
	t.Helper()
	m := pkcs11.NewModule(memtoken.NewProvider())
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
	m := pkcs11.NewModule(memtoken.NewProvider())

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
	if err != nil || tInfo.Label != "smartcard-go memtoken" {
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
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(memtoken.DefaultUserPIN)); err != nil {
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
	if err := m.SetPIN(hSess, []byte(memtoken.DefaultUserPIN), []byte("654321")); err != nil {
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
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(memtoken.DefaultUserPIN)); err != nil {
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
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(memtoken.DefaultUserPIN)); err != nil {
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
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(memtoken.DefaultUserPIN)); err != nil {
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
	if err := m.Login(hSess, pkcs11.UserNormal, []byte(memtoken.DefaultUserPIN)); err != nil {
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
}
