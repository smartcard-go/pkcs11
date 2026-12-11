# pkcs11

Build custom **PKCS#11 v3.2** (with full v3.0 and v2.40 compatibility) Cryptoki modules in idiomatic Go 1.27 and compile them directly into loadable C shared libraries (`.so`, `.dylib`, `.dll`) backed by the official upstream **OASIS PKCS#11 v3.20 C headers**.

## Architecture

- **`github.com/smartcard-go/pkcs11`** *(pure Go, zero cgo)*:
  - Small backend interfaces (`Provider`, `Slot`, `Token`, `Session`) plus optional extensions (`Authenticator`, `PINManager`, `KeyGenerator`, `ObjectManager`, `RandomSource`, `MechanismLister`, `Finalizer`).
  - Automatic PKCS#11 object and `CKA_*` attribute synthesis directly from Go standard-library types (`crypto.Signer`, `crypto.Decrypter`, `*x509.Certificate`, `*ecdh.PrivateKey`, `crypto/mlkem`).
  - Full concurrency-safe PKCS#11 v3.2 `Module` state machine (sessions, object handles, `FindObjects`, two-pass buffer sizing, RSA PKCS#1 v1.5 / PSS / OAEP, ECDSA, Ed25519, ECDH, ML-KEM `EncapsulateKey`/`DecapsulateKey`, ML-DSA, Digest, `SessionCancel`).
- **`github.com/smartcard-go/pkcs11/cabi`** *(cgo bridge)*:
  - Compiles against the vendored upstream OASIS PKCS#11 v3.20 headers (`cabi/include/pkcs11*.h`).
  - Exports all `C_*` Cryptoki symbols, `C_GetFunctionList` (v2.40), `C_GetInterfaceList`, and `C_GetInterface` (v3.2, v3.0, v2.40).
- **`github.com/smartcard-go/pkcs11/memtoken`** *(pure Go reference backend)*:
  - Complete in-memory `Provider` pre-seeded with RSA-2048 (+ self-signed X.509 certificate), ECDSA P-256, Ed25519, X25519, and ML-KEM-768 keys.

## Quick Start: Build a Loadable PKCS#11 Module

Implement `pkcs11.Provider` in pure Go, register it in `init()`, blank-import `cabi`, and compile with `-buildmode=c-shared`:

```go
package main

import (
	"github.com/smartcard-go/pkcs11"
	_ "github.com/smartcard-go/pkcs11/cabi"
	"github.com/smartcard-go/pkcs11/memtoken"
)

func init() {
	pkcs11.Register(memtoken.NewProvider())
}

func main() {}
```

Build the C shared library:

```sh
# Linux
go build -buildmode=c-shared -o libmemtoken_pkcs11.so ./example/memmodule

# macOS
go build -buildmode=c-shared -o libmemtoken_pkcs11.dylib ./example/memmodule

# Windows (with MinGW-w64 / GCC)
go build -buildmode=c-shared -o memtoken_pkcs11.dll ./example/memmodule
```

You can load the resulting library directly from OpenSSL (`pkcs11-provider`), `pkcs11-tool`, OpenSSH (`ssh-keygen -D`), NSS (`modutil`), or any C/C++/Rust/Python Cryptoki client.

## Writing a Custom Backend

```go
func (s *mySession) Objects() ([]pkcs11.Object, error) {
	// Synthesize PKCS#11 public/private key objects from any crypto.Signer
	// (e.g. a PIV smartcard, YubiKey, Cloud KMS, or TPM):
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
CGO_ENABLED=0 go test . ./memtoken
```

## License

MIT — see [LICENSE](LICENSE). Upstream OASIS PKCS#11 v3.20 headers under `cabi/include/` retain their original OASIS Open copyright notices.
