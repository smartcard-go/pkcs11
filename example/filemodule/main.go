// Command filemodule builds a loadable PKCS#11 v3.2 C shared library backed by
// the filesystem-persistent reference provider in
// [github.com/smartcard-go/pkcs11/filetoken].
//
// Token state is stored in the directory configured by PKCS11_FILETOKEN_DIR,
// defaulting to $XDG_CONFIG_HOME/smartcard-go/filetoken.
//
// Build as a C shared library:
//
//	go build -buildmode=c-shared -o libfiletoken_pkcs11.so ./example/filemodule
package main

import (
	"fmt"
	"os"

	"github.com/smartcard-go/pkcs11"
	_ "github.com/smartcard-go/pkcs11/cabi"
	"github.com/smartcard-go/pkcs11/filetoken"
)

func init() {
	p, err := filetoken.NewProvider()
	if err != nil {
		fmt.Fprintf(os.Stderr, "filemodule: %v\n", err)
		return
	}
	pkcs11.Register(p)
}

func main() {}
