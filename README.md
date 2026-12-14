# pkcs11

Build custom **PKCS#11 v3.2** (with full v3.0 and v2.40 compatibility) Cryptoki modules in idiomatic Go 1.27 and compile them directly into loadable C shared libraries (`.so`, `.dylib`, `.dll`) backed by the official upstream **OASIS PKCS#11 v3.20 C headers**.

## Architecture

- **`github.com/smartcard-go/pkcs11`** *(pure Go, zero cgo)*:
  - Minimal backend interfaces (`Provider`, `Slot`, `Token`, `Session`) plus embeddable defaults (`BaseProvider`, `BaseSlot`, `BaseToken`, `BaseSession`) so providers only implement the methods they need.
  - Optional override interfaces (`Finalizer`, `SlotEventWaiter`, `TokenInitializer`, `MechanismLister`, `Authenticator`, `PINManager`, `KeyGenerator`, `ObjectManager`, `AttributeResolver`, `AttributeSetter`, `ObjectSizer`, `ObjectCopier`, `RandomSource`).
  - Automatic PKCS#11 object and OASIS PKCS#11 v3.2 class-default `CKA_*` attribute synthesis directly from Go standard-library types (`crypto.Signer`, `crypto.Decrypter`, `*x509.Certificate`, `*ecdh.PrivateKey`, `crypto/mlkem`), eliminating missing-attribute warnings in `pkcs11-tool`, OpenSSL, and NSS.
  - Full concurrency-safe PKCS#11 v3.2 `Module` state machine with SDK defaults for private object visibility filtering, session counts, two-pass buffer sizing, `C_GetAttributeValue`, `C_SetAttributeValue`, `C_GetObjectSize`, `C_CopyObject`, `C_WaitForSlotEvent`, RSA PKCS#1 v1.5 / PSS / OAEP, ECDSA, Ed25519, ECDH, ML-KEM `EncapsulateKey`/`DecapsulateKey`, ML-DSA, Digest, and `SessionCancel`.
- **`github.com/smartcard-go/pkcs11/cabi`** *(cgo bridge)*:
  - Compiles against the vendored upstream OASIS PKCS#11 v3.20 headers (`cabi/include/pkcs11*.h`).
  - Exports all `C_*` Cryptoki symbols, `C_GetFunctionList` (v2.40), `C_GetInterfaceList`, and `C_GetInterface` (v3.2, v3.0, v2.40).
- **`github.com/smartcard-go/pkcs11/filetoken`** *(pure Go filesystem-backed reference backend)*:
  - Complete persistent `Provider` storing salted PBKDF2-SHA256 PIN hashes, keys, X.509 certificates, and data objects on disk (`PKCS11_FILETOKEN_DIR`, defaulting to `$XDG_CONFIG_HOME/smartcard-go/filetoken`), pre-seeded with RSA-2048 (+ self-signed X.509 certificate), ECDSA P-256, Ed25519, X25519, and ML-KEM-768 keys.
- **`github.com/smartcard-go/pkcs11/uri`** *(pure Go, zero cgo)*:
  - RFC 7512 PKCS#11 URI parser, canonical formatter (`String` / `Redacted`), library/slot/token matchers, search template builder, and `pin-value` / `file:` `pin-source` resolver.
- **`github.com/smartcard-go/pkcs11/client`** *(cgo PKCS#11 v3.2 / v2.40 consumer)*:
  - Dynamically loads any PKCS#11 `.so`/`.dylib`/`.dll` (`C_GetInterface` v3.2 with automatic fallback to v2.40 `C_GetFunctionList`) and exposes concurrency-safe `Module` / `Session` bindings, RFC 7512 `OpenURI` / `FindByURI`, and Go `crypto.Signer`, `crypto.Decrypter`, ECDH, ML-DSA (with FIPS 204 context), and ML-KEM `EncapsulateMLKEM` / `DecapsulateMLKEM` adapters.

## Quick Start: Build a Loadable PKCS#11 Module

Implement `pkcs11.Provider` in pure Go, register it in `init()`, blank-import `cabi`, and compile with `-buildmode=c-shared`:

```go
package main

import (
	"log"

	"github.com/smartcard-go/pkcs11"
	_ "github.com/smartcard-go/pkcs11/cabi"
	"github.com/smartcard-go/pkcs11/filetoken"
)

func init() {
	p, err := filetoken.NewProvider()
	if err != nil {
		log.Fatal(err)
	}
	pkcs11.Register(p)
}

func main() {}
```

Build the C shared library:

```sh
# Linux
go build -buildmode=c-shared -o libfiletoken_pkcs11.so ./example/filemodule

# macOS
go build -buildmode=c-shared -o libfiletoken_pkcs11.dylib ./example/filemodule

# Windows (with MinGW-w64 / GCC)
go build -buildmode=c-shared -o filetoken_pkcs11.dll ./example/filemodule
```

You can load the resulting library directly from OpenSSL (`pkcs11-provider`), `pkcs11-tool`, OpenSSH (`ssh-keygen -D`), NSS (`modutil`), or any C/C++/Rust/Python Cryptoki client. Set `PKCS11_FILETOKEN_DIR=/path/to/store` to isolate or share token storage across processes.

## Writing a Custom Backend

```go
type myProvider struct { pkcs11.BaseProvider }
type mySlot struct { pkcs11.BaseSlot; tok *myToken }
type myToken struct { pkcs11.BaseToken }
type mySession struct { pkcs11.BaseSession }

func (s *mySession) Objects() ([]pkcs11.Object, error) {
	// Synthesize PKCS#11 public/private key objects from any crypto.Signer
	// (e.g. a PIV smartcard, Cloud KMS, or TPM):
	pub, priv := pkcs11.NewKeyPairObjects([]byte{0x01}, "Auth Key", mySigner)
	cert := pkcs11.NewCertificateObject([]byte{0x01}, "Auth Key", myX509Cert)
	return []pkcs11.Object{cert, pub, priv}, nil
}
```

For post-quantum keys (PKCS#11 v3.2):
- `pkcs11.NewMLKEMKeyPairObjects(...)` works directly with Go stdlib `*mlkem.DecapsulationKey768` / `*mlkem.DecapsulationKey1024` or any custom `pkcs11.Decapsulator`.
- `pkcs11.NewMLDSAKeyPairObjects(...)` works with any `crypto.Signer` or `pkcs11.ContextSigner`.

## Testing

```sh
# Pure-Go unit tests + real -buildmode=c-shared C dlopen E2E test:
go test -v -race ./...

# Verify pure-Go packages compile with CGO_ENABLED=0 across platforms:
CGO_ENABLED=0 go test . ./filetoken
```

## License

MIT — see [LICENSE](LICENSE). Upstream OASIS PKCS#11 v3.20 headers under `cabi/include/` retain their original OASIS Open copyright notices.
