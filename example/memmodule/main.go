// Command memmodule builds a loadable PKCS#11 v3.2 C shared library backed by
// the in-memory reference provider in [github.com/smartcard-go/pkcs11/memtoken].
//
// Build as a C shared library:
//
//	go build -buildmode=c-shared -o libmemtoken_pkcs11.so ./example/memmodule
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
