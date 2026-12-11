//go:build !windows

package pkcs11

import "unsafe"

// On LP64 Unix systems (Linux/macOS 64-bit), C unsigned long is pointer-sized
// (8 bytes on 64-bit, 4 bytes on 32-bit).
func nativeUlongSize() int {
	return int(unsafe.Sizeof(uintptr(0)))
}
