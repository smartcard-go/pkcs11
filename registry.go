package pkcs11

import "sync"

var (
	regMu       sync.RWMutex
	regProvider Provider
)

// Register registers p as the active [Provider] served by the C ABI package
// [github.com/smartcard-go/pkcs11/cabi]. Call Register from func init() in
// your module's main package before building with `go build -buildmode=c-shared`.
func Register(p Provider) {
	regMu.Lock()
	defer regMu.Unlock()
	regProvider = p
}

// Registered returns the currently registered [Provider], or nil.
func Registered() Provider {
	regMu.RLock()
	defer regMu.RUnlock()
	return regProvider
}
