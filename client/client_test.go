//go:build cgo && unix

package client_test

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
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/smartcard-go/pkcs11"
	"github.com/smartcard-go/pkcs11/client"
	"github.com/smartcard-go/pkcs11/filetoken"
	"github.com/smartcard-go/pkcs11/uri"
)

func buildFileModuleSO(t *testing.T, dir string) string {
	t.Helper()
	ext := ".so"
	if runtime.GOOS == "darwin" {
		ext = ".dylib"
	}
	soPath := filepath.Join(dir, "libfiletoken_pkcs11"+ext)
	cmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", soPath, "../example/filemodule")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build filemodule: %v\n%s", err, out)
	}
	return soPath
}

func TestClientAgainstFileModuleE2E(t *testing.T) {
	tmp := t.TempDir()
	storeDir := filepath.Join(tmp, "store")
	t.Setenv("PKCS11_FILETOKEN_DIR", storeDir)
	soPath := buildFileModuleSO(t, tmp)

	mod, err := client.Open(soPath)
	if err != nil {
		t.Fatalf("client.Open: %v", err)
	}
	defer func() {
		if err := mod.Close(); err != nil {
			t.Errorf("mod.Close: %v", err)
		}
	}()

	if !mod.HasV32() {
		t.Fatal("expected PKCS#11 v3.2 interface from filemodule")
	}

	info, err := mod.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.ManufacturerID != "smartcard-go" {
		t.Fatalf("LibraryInfo.ManufacturerID = %q, want smartcard-go", info.ManufacturerID)
	}

	slots, err := mod.Slots(true)
	if err != nil || len(slots) != 1 {
		t.Fatalf("Slots(true) = (%v, %v), want 1 slot", slots, err)
	}
	slotID := slots[0]

	tokInfo, err := mod.TokenInfo(slotID)
	if err != nil {
		t.Fatalf("TokenInfo: %v", err)
	}
	if tokInfo.Model != "FileToken v3.2" {
		t.Fatalf("TokenInfo.Model = %q, want FileToken v3.2", tokInfo.Model)
	}

	mechs, err := mod.Mechanisms(slotID)
	if err != nil || len(mechs) == 0 {
		t.Fatalf("Mechanisms = (%d, %v)", len(mechs), err)
	}

	sess, err := mod.OpenSession(slotID, pkcs11.SessionRWSession)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.Login(pkcs11.UserNormal, []byte(filetoken.DefaultUserPIN)); err != nil {
		t.Fatalf("Login: %v", err)
	}

	findOne := func(class pkcs11.ObjectClass, label string) client.ObjectHandle {
		t.Helper()
		handles, err := sess.FindObjects(
			pkcs11.AttrUlong(pkcs11.AttrClass, uint64(class)),
			pkcs11.AttrString(pkcs11.AttrLabel, label),
		)
		if err != nil || len(handles) != 1 {
			t.Fatalf("FindObjects(%v, %q) = (%v, %v), want 1", class, label, handles, err)
		}
		return handles[0]
	}

	msg := []byte("smartcard-go pkcs11 client v3.2 end-to-end test")
	digest := sha256.Sum256(msg)

	// 1. RSA-2048 crypto.Signer (PKCS#1 v1.5 + PSS) & crypto.Decrypter (PKCS#1 v1.5 + OAEP).
	rsaPubH := findOne(pkcs11.ClassPublicKey, "RSA-2048")
	rsaPrivH := findOne(pkcs11.ClassPrivateKey, "RSA-2048")
	rsaCertH := findOne(pkcs11.ClassCertificate, "RSA-2048")

	cert, err := sess.Certificate(rsaCertH)
	if err != nil || cert.Subject.CommonName == "" {
		t.Fatalf("Certificate(RSA-2048) = (%v, %v)", cert, err)
	}

	rsaSigner, err := sess.Signer(0, rsaPrivH) // resolve pub by CKA_ID
	if err != nil {
		t.Fatalf("Signer(RSA): %v", err)
	}
	rsaPub, ok := rsaSigner.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatalf("RSA signer public key type = %T", rsaSigner.Public())
	}

	sigV15, err := rsaSigner.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("RSA PKCS#1 v1.5 Sign: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sigV15); err != nil {
		t.Fatalf("RSA PKCS#1 v1.5 Verify: %v", err)
	}

	pssOpts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	sigPSS, err := rsaSigner.Sign(rand.Reader, digest[:], pssOpts)
	if err != nil {
		t.Fatalf("RSA-PSS Sign: %v", err)
	}
	if err := rsa.VerifyPSS(rsaPub, crypto.SHA256, digest[:], sigPSS, pssOpts); err != nil {
		t.Fatalf("RSA-PSS Verify: %v", err)
	}

	rsaDec, err := sess.Decrypter(rsaPubH, rsaPrivH)
	if err != nil {
		t.Fatalf("Decrypter(RSA): %v", err)
	}
	ctOAEP, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ptOAEP, err := rsaDec.Decrypt(rand.Reader, ctOAEP, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil || !bytes.Equal(ptOAEP, msg) {
		t.Fatalf("RSA-OAEP Decrypt = (%q, %v), want %q", ptOAEP, err, msg)
	}

	// 2. ECDSA P-256 crypto.Signer.
	ecPrivH := findOne(pkcs11.ClassPrivateKey, "EC-P256")
	ecSigner, err := sess.Signer(0, ecPrivH)
	if err != nil {
		t.Fatalf("Signer(EC): %v", err)
	}
	ecPub := ecSigner.Public().(*ecdsa.PublicKey)
	ecSig, err := ecSigner.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("ECDSA Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(ecPub, digest[:], ecSig) {
		t.Fatal("ECDSA VerifyASN1 failed")
	}

	// 3. Ed25519 crypto.Signer.
	edPrivH := findOne(pkcs11.ClassPrivateKey, "Ed25519")
	edSigner, err := sess.Signer(0, edPrivH)
	if err != nil {
		t.Fatalf("Signer(Ed25519): %v", err)
	}
	edPub := edSigner.Public().(ed25519.PublicKey)
	edSig, err := edSigner.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatalf("Ed25519 Sign: %v", err)
	}
	if !ed25519.Verify(edPub, msg, edSig) {
		t.Fatal("Ed25519 Verify failed")
	}

	// 4. X25519 ECDH.
	xPubH := findOne(pkcs11.ClassPublicKey, "X25519")
	xPrivH := findOne(pkcs11.ClassPrivateKey, "X25519")
	xPubAny, err := sess.PublicKey(xPubH)
	if err != nil {
		t.Fatalf("PublicKey(X25519): %v", err)
	}
	xPub := xPubAny.(*ecdh.PublicKey)
	peerPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gotSecret, err := sess.ECDH(xPrivH, peerPriv.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("ECDH(X25519): %v", err)
	}
	wantSecret, err := peerPriv.ECDH(xPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSecret, wantSecret) {
		t.Fatalf("X25519 shared secret mismatch")
	}

	// 5. ML-DSA-65 crypto.Signer (plain & FIPS 204 context).
	mlPubH, mlPrivH, err := sess.GenerateKeyPair(
		pkcs11.Mechanism{Type: pkcs11.MechMLDSAKeyPairGen},
		[]pkcs11.Attribute{
			pkcs11.AttrBool(pkcs11.AttrToken, true),
			pkcs11.AttrString(pkcs11.AttrLabel, "Client-ML-DSA-65"),
			pkcs11.AttrBytes(pkcs11.AttrID, []byte{0x44}),
			pkcs11.AttrUlong(pkcs11.AttrParameterSet, uint64(pkcs11.ParamMLDSA65)),
		},
		[]pkcs11.Attribute{
			pkcs11.AttrBool(pkcs11.AttrToken, true),
			pkcs11.AttrString(pkcs11.AttrLabel, "Client-ML-DSA-65"),
			pkcs11.AttrBytes(pkcs11.AttrID, []byte{0x44}),
		},
	)
	if err != nil {
		t.Fatalf("GenerateKeyPair(ML-DSA-65): %v", err)
	}
	mlSigner, err := sess.Signer(mlPubH, mlPrivH)
	if err != nil {
		t.Fatalf("Signer(ML-DSA-65): %v", err)
	}
	mlPub := mlSigner.Public().(*mldsa.PublicKey)
	mlSig, err := mlSigner.Sign(rand.Reader, msg, nil)
	if err != nil {
		t.Fatalf("ML-DSA-65 Sign(plain): %v", err)
	}
	if err := mldsa.Verify(mlPub, msg, mlSig, nil); err != nil {
		t.Fatalf("ML-DSA-65 Verify(plain): %v", err)
	}
	mlOpts := &mldsa.Options{Context: "pkcs11-client-ctx"}
	mlCtxSig, err := mlSigner.Sign(rand.Reader, msg, mlOpts)
	if err != nil {
		t.Fatalf("ML-DSA-65 Sign(ctx): %v", err)
	}
	if err := mldsa.Verify(mlPub, msg, mlCtxSig, mlOpts); err != nil {
		t.Fatalf("ML-DSA-65 Verify(ctx): %v", err)
	}

	// 6. ML-KEM-768 PKCS#11 v3.2 EncapsulateMLKEM + DecapsulateMLKEM.
	kemPubH := findOne(pkcs11.ClassPublicKey, "ML-KEM-768")
	kemPrivH := findOne(pkcs11.ClassPrivateKey, "ML-KEM-768")
	kemPubAny, err := sess.PublicKey(kemPubH)
	if err != nil {
		t.Fatalf("PublicKey(ML-KEM-768): %v", err)
	}
	if _, ok := kemPubAny.(*mlkem.EncapsulationKey768); !ok {
		t.Fatalf("ML-KEM-768 public key type = %T", kemPubAny)
	}
	ct, ss1, err := sess.EncapsulateMLKEM(kemPubH)
	if err != nil {
		t.Fatalf("EncapsulateMLKEM: %v", err)
	}
	ss2, err := sess.DecapsulateMLKEM(kemPrivH, ct)
	if err != nil {
		t.Fatalf("DecapsulateMLKEM: %v", err)
	}
	if len(ss1) != 32 || !bytes.Equal(ss1, ss2) {
		t.Fatalf("ML-KEM-768 shared secret mismatch: len=%d", len(ss1))
	}

	// 7. CreateObject / GetAttribute / DestroyObject on CKO_DATA.
	hData, err := sess.CreateObject(
		pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassData)),
		pkcs11.AttrBool(pkcs11.AttrToken, true),
		pkcs11.AttrString(pkcs11.AttrApplication, "smartcard-go"),
		pkcs11.AttrString(pkcs11.AttrLabel, "client-note"),
		pkcs11.AttrBytes(pkcs11.AttrValue, []byte("hello-pkcs11-client")),
	)
	if err != nil {
		t.Fatalf("CreateObject(ClassData): %v", err)
	}
	gotData, err := sess.GetAttribute(hData, pkcs11.AttrValue)
	if err != nil || string(gotData) != "hello-pkcs11-client" {
		t.Fatalf("GetAttribute(ClassData) = (%q, %v)", gotData, err)
	}
	if err := sess.DestroyObject(hData); err != nil {
		t.Fatalf("DestroyObject(ClassData): %v", err)
	}

	// 8. RFC 7512 FindByURI lookup.
	objURI := uri.FromObject(tokInfo, pkcs11.ClassPrivateKey, "Ed25519", []byte{0x03})
	objURI.PINValue = filetoken.DefaultUserPIN
	res, err := mod.FindByURI(objURI)
	if err != nil {
		t.Fatalf("FindByURI(%s): %v", objURI.Redacted(), err)
	}
	defer func() { _ = res.Close() }()
	if len(res.Handles) != 1 {
		t.Fatalf("FindByURI handles = %v, want 1", res.Handles)
	}

	// 9. Random generation.
	rnd, err := sess.GenerateRandom(32)
	if err != nil || len(rnd) != 32 {
		t.Fatalf("GenerateRandom = (%d, %v)", len(rnd), err)
	}

	// Close primary session/module, then verify one-line client.OpenURI.
	_ = res.Close()
	_ = sess.Close()
	if err := mod.Close(); err != nil {
		t.Fatalf("mod.Close before OpenURI: %v", err)
	}

	objURI.ModulePath = soPath
	uRes, err := client.OpenURI(objURI.String(), "")
	if err != nil {
		t.Fatalf("client.OpenURI: %v", err)
	}
	defer func() { _ = uRes.Close() }()
	if len(uRes.Handles) != 1 {
		t.Fatalf("OpenURI handles = %v, want 1", uRes.Handles)
	}
	uSigner, err := uRes.Session.Signer(0, uRes.Handles[0])
	if err != nil {
		t.Fatalf("OpenURI Signer: %v", err)
	}
	uSig, err := uSigner.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil || !ed25519.Verify(uSigner.Public().(ed25519.PublicKey), msg, uSig) {
		t.Fatalf("OpenURI Ed25519 Sign/Verify failed: %v", err)
	}
	_ = uRes.Close()

	_ = os.Remove(soPath)
}
