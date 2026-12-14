package uri_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smartcard-go/pkcs11"
	"github.com/smartcard-go/pkcs11/uri"
)

func TestParseFormatAndMatch(t *testing.T) {
	raw := "PKCS11:model=YubiKey%205%20PIV;manufacturer=Yubico;serial=15473040;token=YubiKey%20PIV;slot-id=0;id=%9a%01;object=YubiKey%20PIV%209A;type=private?pin-value=123456&module-path=/usr/lib/yubikey_pkcs11.so"

	u, err := uri.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if u.Model != "YubiKey 5 PIV" || u.Manufacturer != "Yubico" || u.Serial != "15473040" || u.Token != "YubiKey PIV" {
		t.Fatalf("unexpected token fields: %+v", u)
	}
	if u.SlotID == nil || *u.SlotID != 0 {
		t.Fatalf("SlotID = %v, want 0", u.SlotID)
	}
	if !u.HasID || !bytes.Equal(u.ID, []byte{0x9a, 0x01}) {
		t.Fatalf("ID = %x (HasID=%v), want 9a01", u.ID, u.HasID)
	}
	if u.Object != "YubiKey PIV 9A" || u.Type != "private" {
		t.Fatalf("object=%q type=%q", u.Object, u.Type)
	}
	if u.PINValue != "123456" || u.ModulePath != "/usr/lib/yubikey_pkcs11.so" {
		t.Fatalf("query fields: pin=%q module-path=%q", u.PINValue, u.ModulePath)
	}

	cls, ok := u.ObjectClass()
	if !ok || cls != pkcs11.ClassPrivateKey {
		t.Fatalf("ObjectClass() = (%v, %v), want ClassPrivateKey", cls, ok)
	}

	tmpl := u.ObjectTemplate()
	if len(tmpl) != 3 {
		t.Fatalf("ObjectTemplate len = %d, want 3", len(tmpl))
	}

	// Canonical round-trip.
	formatted := u.String()
	u2, err := uri.Parse(formatted)
	if err != nil {
		t.Fatalf("re-Parse(%q): %v", formatted, err)
	}
	if u2.Model != u.Model || !bytes.Equal(u2.ID, u.ID) || u2.PINValue != u.PINValue || u2.ModulePath != u.ModulePath {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", u2, u)
	}

	redacted := u.Redacted()
	if strings.Contains(redacted, "123456") || strings.Contains(redacted, "pin-value") {
		t.Fatalf("Redacted() leaked PIN: %s", redacted)
	}

	// Token/slot matching.
	tok := pkcs11.TokenInfo{
		Model:          "YubiKey 5 PIV",
		ManufacturerID: "Yubico",
		SerialNumber:   "15473040",
		Label:          "YubiKey PIV",
	}
	if !u.MatchToken(tok) {
		t.Fatal("MatchToken = false, want true")
	}
	tok.SerialNumber = "99999999"
	if u.MatchToken(tok) {
		t.Fatal("MatchToken = true for mismatched serial, want false")
	}
	if !u.MatchSlot(0, pkcs11.SlotInfo{}) {
		t.Fatal("MatchSlot(0) = false, want true")
	}
	if u.MatchSlot(1, pkcs11.SlotInfo{}) {
		t.Fatal("MatchSlot(1) = true, want false")
	}
}

func TestLibraryMatchAndFromObject(t *testing.T) {
	u, err := uri.Parse("pkcs11:library-manufacturer=smartcard-go;library-description=filetoken;library-version=3.2")
	if err != nil {
		t.Fatal(err)
	}
	if !u.MatchLibrary(pkcs11.LibraryInfo{
		ManufacturerID:     "smartcard-go",
		LibraryDescription: "filetoken",
		LibraryVersion:     pkcs11.Version{Major: 3, Minor: 2},
	}) {
		t.Fatal("MatchLibrary = false, want true")
	}
	if u.MatchLibrary(pkcs11.LibraryInfo{
		ManufacturerID:     "smartcard-go",
		LibraryDescription: "filetoken",
		LibraryVersion:     pkcs11.Version{Major: 2, Minor: 40},
	}) {
		t.Fatal("MatchLibrary matched wrong version")
	}

	built := uri.FromObject(pkcs11.TokenInfo{
		Model:          "FileToken v3.2",
		ManufacturerID: "smartcard-go",
		SerialNumber:   "00000001",
		Label:          "smartcard-go filetoken",
	}, pkcs11.ClassCertificate, "RSA-2048", []byte{0x01})
	want := "pkcs11:model=FileToken%20v3.2;manufacturer=smartcard-go;serial=00000001;token=smartcard-go%20filetoken;id=%01;object=RSA-2048;type=cert"
	if got := built.String(); got != want {
		t.Fatalf("FromObject.String() =\n  %s\nwant:\n  %s", got, want)
	}
}

func TestResolvePIN(t *testing.T) {
	pinFile := filepath.Join(t.TempDir(), "pin.txt")
	if err := os.WriteFile(pinFile, []byte("654321\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	u, err := uri.Parse("pkcs11:type=private?pin-source=file://" + pinFile)
	if err != nil {
		t.Fatal(err)
	}
	pin, ok, err := u.ResolvePIN()
	if err != nil || !ok || string(pin) != "654321" {
		t.Fatalf("ResolvePIN(file) = (%q, %v, %v), want (654321, true, nil)", pin, ok, err)
	}

	// Unsupported scheme must be rejected (no command execution).
	uBad, err := uri.Parse("pkcs11:type=private?pin-source=|echo%20123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := uBad.ResolvePIN(); err == nil {
		t.Fatal("expected error for non-file pin-source")
	}
}

func TestParseErrors(t *testing.T) {
	cases := []string{
		"http://example.com",
		"pkcs11:token=a;token=b",
		"pkcs11:type=bogus",
		"pkcs11:slot-id=notanumber",
		"pkcs11:id=%ZZ",
		"pkcs11:id=%9",
		"pkcs11:;token=a",
		"pkcs11:token=a?pin-value=1&pin-value=2",
	}
	for _, tc := range cases {
		if _, err := uri.Parse(tc); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", tc)
		}
	}
}
