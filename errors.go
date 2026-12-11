// Package pkcs11 is an idiomatic Go 1.27 framework for building PKCS#11 v3.2
// providers and producing loadable C shared-library modules (.so, .dylib, .dll)
// via the companion [github.com/smartcard-go/pkcs11/cabi] cgo bridge.
//
// The core package has zero cgo dependencies so backends can be written and
// unit-tested cleanly with pure Go before linking into a C shared library.
package pkcs11

import (
	"errors"
	"fmt"
)

// RV is a PKCS#11 Cryptoki return value (CK_RV). A value of [OK] (0) indicates
// success; all non-zero values implement the error interface.
type RV uint64

// Standard PKCS#11 v3.2 CK_RV status codes.
const (
	OK                            RV = 0x00000000
	ErrCancel                     RV = 0x00000001
	ErrHostMemory                 RV = 0x00000002
	ErrSlotIDInvalid              RV = 0x00000003
	ErrGeneralError               RV = 0x00000005
	ErrFunctionFailed             RV = 0x00000006
	ErrArgumentsBad               RV = 0x00000007
	ErrNoEvent                    RV = 0x00000008
	ErrAttributeReadOnly          RV = 0x00000010
	ErrAttributeSensitive         RV = 0x00000011
	ErrAttributeTypeInvalid       RV = 0x00000012
	ErrAttributeValueInvalid      RV = 0x00000013
	ErrActionProhibited           RV = 0x0000001B
	ErrDataInvalid                RV = 0x00000020
	ErrDataLenRange               RV = 0x00000021
	ErrDeviceError                RV = 0x00000030
	ErrDeviceMemory               RV = 0x00000031
	ErrDeviceRemoved              RV = 0x00000032
	ErrEncryptedDataInvalid       RV = 0x00000040
	ErrEncryptedDataLenRange      RV = 0x00000041
	ErrFunctionCanceled           RV = 0x00000050
	ErrFunctionNotParallel        RV = 0x00000051
	ErrFunctionNotSupported       RV = 0x00000054
	ErrKeyHandleInvalid           RV = 0x00000060
	ErrKeySizeRange               RV = 0x00000062
	ErrKeyTypeInconsistent        RV = 0x00000063
	ErrKeyFunctionNotPermitted    RV = 0x00000068
	ErrMechanismInvalid           RV = 0x00000070
	ErrMechanismParamInvalid      RV = 0x00000071
	ErrObjectHandleInvalid        RV = 0x00000082
	ErrOperationActive            RV = 0x00000090
	ErrOperationNotInitialized    RV = 0x00000091
	ErrPINIncorrect               RV = 0x000000A0
	ErrPINInvalid                 RV = 0x000000A1
	ErrPINLenRange                RV = 0x000000A2
	ErrPINExpired                 RV = 0x000000A3
	ErrPINLocked                  RV = 0x000000A4
	ErrSessionClosed              RV = 0x000000B0
	ErrSessionCount               RV = 0x000000B1
	ErrSessionHandleInvalid       RV = 0x000000B3
	ErrSessionParallelNotSupport  RV = 0x000000B4
	ErrSessionReadOnly            RV = 0x000000B5
	ErrSessionExists              RV = 0x000000B6
	ErrSessionReadOnlyExists      RV = 0x000000B7
	ErrSessionReadWriteSOExists   RV = 0x000000B8
	ErrSignatureInvalid           RV = 0x000000C0
	ErrSignatureLenRange          RV = 0x000000C1
	ErrTemplateIncomplete         RV = 0x000000D0
	ErrTemplateInconsistent       RV = 0x000000D1
	ErrTokenNotPresent            RV = 0x000000E0
	ErrTokenNotRecognized         RV = 0x000000E1
	ErrTokenWriteProtected        RV = 0x000000E2
	ErrUserAlreadyLoggedIn        RV = 0x00000100
	ErrUserNotLoggedIn            RV = 0x00000101
	ErrUserPINNotInitialized      RV = 0x00000102
	ErrUserTypeInvalid            RV = 0x00000103
	ErrUserAnotherAlreadyLoggedIn RV = 0x00000104
	ErrBufferTooSmall             RV = 0x00000150
	ErrCryptokiNotInitialized     RV = 0x00000190
	ErrCryptokiAlreadyInitialized RV = 0x00000191
	ErrRandomNoRNG                RV = 0x00000121
	ErrEncapsulatedKeyBad         RV = 0x00000201
)

var rvNames = map[RV]string{
	OK:                            "CKR_OK",
	ErrCancel:                     "CKR_CANCEL",
	ErrHostMemory:                 "CKR_HOST_MEMORY",
	ErrSlotIDInvalid:              "CKR_SLOT_ID_INVALID",
	ErrGeneralError:               "CKR_GENERAL_ERROR",
	ErrFunctionFailed:             "CKR_FUNCTION_FAILED",
	ErrArgumentsBad:               "CKR_ARGUMENTS_BAD",
	ErrNoEvent:                    "CKR_NO_EVENT",
	ErrAttributeReadOnly:          "CKR_ATTRIBUTE_READ_ONLY",
	ErrAttributeSensitive:         "CKR_ATTRIBUTE_SENSITIVE",
	ErrAttributeTypeInvalid:       "CKR_ATTRIBUTE_TYPE_INVALID",
	ErrAttributeValueInvalid:      "CKR_ATTRIBUTE_VALUE_INVALID",
	ErrActionProhibited:           "CKR_ACTION_PROHIBITED",
	ErrDataInvalid:                "CKR_DATA_INVALID",
	ErrDataLenRange:               "CKR_DATA_LEN_RANGE",
	ErrDeviceError:                "CKR_DEVICE_ERROR",
	ErrDeviceMemory:               "CKR_DEVICE_MEMORY",
	ErrDeviceRemoved:              "CKR_DEVICE_REMOVED",
	ErrEncryptedDataInvalid:       "CKR_ENCRYPTED_DATA_INVALID",
	ErrEncryptedDataLenRange:      "CKR_ENCRYPTED_DATA_LEN_RANGE",
	ErrFunctionCanceled:           "CKR_FUNCTION_CANCELED",
	ErrFunctionNotParallel:        "CKR_FUNCTION_NOT_PARALLEL",
	ErrFunctionNotSupported:       "CKR_FUNCTION_NOT_SUPPORTED",
	ErrKeyHandleInvalid:           "CKR_KEY_HANDLE_INVALID",
	ErrKeySizeRange:               "CKR_KEY_SIZE_RANGE",
	ErrKeyTypeInconsistent:        "CKR_KEY_TYPE_INCONSISTENT",
	ErrKeyFunctionNotPermitted:    "CKR_KEY_FUNCTION_NOT_PERMITTED",
	ErrMechanismInvalid:           "CKR_MECHANISM_INVALID",
	ErrMechanismParamInvalid:      "CKR_MECHANISM_PARAM_INVALID",
	ErrObjectHandleInvalid:        "CKR_OBJECT_HANDLE_INVALID",
	ErrOperationActive:            "CKR_OPERATION_ACTIVE",
	ErrOperationNotInitialized:    "CKR_OPERATION_NOT_INITIALIZED",
	ErrPINIncorrect:               "CKR_PIN_INCORRECT",
	ErrPINInvalid:                 "CKR_PIN_INVALID",
	ErrPINLenRange:                "CKR_PIN_LEN_RANGE",
	ErrPINExpired:                 "CKR_PIN_EXPIRED",
	ErrPINLocked:                  "CKR_PIN_LOCKED",
	ErrSessionClosed:              "CKR_SESSION_CLOSED",
	ErrSessionCount:               "CKR_SESSION_COUNT",
	ErrSessionHandleInvalid:       "CKR_SESSION_HANDLE_INVALID",
	ErrSessionParallelNotSupport:  "CKR_SESSION_PARALLEL_NOT_SUPPORTED",
	ErrSessionReadOnly:            "CKR_SESSION_READ_ONLY",
	ErrSessionExists:              "CKR_SESSION_EXISTS",
	ErrSessionReadOnlyExists:      "CKR_SESSION_READ_ONLY_EXISTS",
	ErrSessionReadWriteSOExists:   "CKR_SESSION_READ_WRITE_SO_EXISTS",
	ErrSignatureInvalid:           "CKR_SIGNATURE_INVALID",
	ErrSignatureLenRange:          "CKR_SIGNATURE_LEN_RANGE",
	ErrTemplateIncomplete:         "CKR_TEMPLATE_INCOMPLETE",
	ErrTemplateInconsistent:       "CKR_TEMPLATE_INCONSISTENT",
	ErrTokenNotPresent:            "CKR_TOKEN_NOT_PRESENT",
	ErrTokenNotRecognized:         "CKR_TOKEN_NOT_RECOGNIZED",
	ErrTokenWriteProtected:        "CKR_TOKEN_WRITE_PROTECTED",
	ErrUserAlreadyLoggedIn:        "CKR_USER_ALREADY_LOGGED_IN",
	ErrUserNotLoggedIn:            "CKR_USER_NOT_LOGGED_IN",
	ErrUserPINNotInitialized:      "CKR_USER_PIN_NOT_INITIALIZED",
	ErrUserTypeInvalid:            "CKR_USER_TYPE_INVALID",
	ErrUserAnotherAlreadyLoggedIn: "CKR_USER_ANOTHER_ALREADY_LOGGED_IN",
	ErrBufferTooSmall:             "CKR_BUFFER_TOO_SMALL",
	ErrCryptokiNotInitialized:     "CKR_CRYPTOKI_NOT_INITIALIZED",
	ErrCryptokiAlreadyInitialized: "CKR_CRYPTOKI_ALREADY_INITIALIZED",
	ErrRandomNoRNG:                "CKR_RANDOM_NO_RNG",
	ErrEncapsulatedKeyBad:         "CKR_ENCAPSULATED_KEY_BAD",
}

// Error implements the error interface.
func (rv RV) Error() string {
	if name, ok := rvNames[rv]; ok {
		return "pkcs11: " + name
	}
	return fmt.Sprintf("pkcs11: CKR(0x%08x)", uint64(rv))
}

// RVOf extracts a PKCS#11 [RV] from err, returning [OK] for nil and
// [ErrDeviceError] for non-RV errors.
func RVOf(err error) RV {
	if err == nil {
		return OK
	}
	if rv, ok := errors.AsType[RV](err); ok {
		return rv
	}
	return ErrDeviceError
}
