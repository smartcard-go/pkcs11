//go:build windows

package pkcs11

// On Windows (both 32-bit and 64-bit LLP64), C unsigned long (CK_ULONG) is always 4 bytes.
func nativeUlongSize() int {
	return 4
}
