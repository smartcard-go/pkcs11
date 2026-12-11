// Package cabi bridges the pure-Go [pkcs11.Module] engine to the official
// upstream OASIS PKCS#11 v3.20 C ABI via cgo.
//
// To build a loadable PKCS#11 shared library (.so / .dylib / .dll), import this
// package for its side effects in a package main, register your [pkcs11.Provider]
// in init(), and compile with -buildmode=c-shared:
//
//	package main
//
//	import (
//		"github.com/smartcard-go/pkcs11"
//		_ "github.com/smartcard-go/pkcs11/cabi"
//	)
//
//	func init() { pkcs11.Register(myProvider()) }
//	func main() {}
package cabi

/*
#include "pkcs11_bridge.h"
*/
import "C"

import (
	"strings"
	"sync"
	"unsafe"

	"github.com/smartcard-go/pkcs11"
)

var (
	modMu     sync.Mutex
	activeMod *pkcs11.Module
)

func getModule() (*pkcs11.Module, C.CK_RV) {
	modMu.Lock()
	m := activeMod
	modMu.Unlock()
	if m == nil {
		return nil, C.CKR_CRYPTOKI_NOT_INITIALIZED
	}
	return m, C.CKR_OK
}

func rv(err error) C.CK_RV {
	return C.CK_RV(pkcs11.RVOf(err))
}

func copyPaddedUTF8(dst []C.CK_UTF8CHAR, s string) {
	for i := range dst {
		dst[i] = C.CK_UTF8CHAR(' ')
	}
	n := min(len(dst), len(s))
	for i := range n {
		dst[i] = C.CK_UTF8CHAR(s[i])
	}
}

func copyPaddedChar(dst []C.CK_CHAR, s string) {
	for i := range dst {
		dst[i] = C.CK_CHAR(' ')
	}
	n := min(len(dst), len(s))
	for i := range n {
		dst[i] = C.CK_CHAR(s[i])
	}
}

func copyCBytes(ptr unsafe.Pointer, n C.CK_ULONG) []byte {
	if ptr == nil || n == 0 {
		return nil
	}
	src := unsafe.Slice((*byte)(ptr), int(n))
	out := make([]byte, len(src))
	copy(out, src)
	return out
}

func parseAttributes(pTemplate C.CK_ATTRIBUTE_PTR, ulCount C.CK_ULONG) ([]pkcs11.Attribute, C.CK_RV) {
	if ulCount == 0 {
		return nil, C.CKR_OK
	}
	if pTemplate == nil {
		return nil, C.CKR_ARGUMENTS_BAD
	}
	raw := unsafe.Slice(pTemplate, int(ulCount))
	attrs := make([]pkcs11.Attribute, len(raw))
	for i, a := range raw {
		attrs[i] = pkcs11.Attribute{
			Type:  pkcs11.AttributeType(a._type),
			Value: copyCBytes(unsafe.Pointer(a.pValue), a.ulValueLen),
		}
	}
	return attrs, C.CKR_OK
}

func parseMechanism(pMech C.CK_MECHANISM_PTR) (pkcs11.Mechanism, C.CK_RV) {
	if pMech == nil {
		return pkcs11.Mechanism{}, C.CKR_ARGUMENTS_BAD
	}
	m := pkcs11.Mechanism{Type: pkcs11.MechanismType(pMech.mechanism)}
	if pMech.pParameter == nil || pMech.ulParameterLen == 0 {
		return m, C.CKR_OK
	}
	switch m.Type {
	case pkcs11.MechRSAPKCSPSS,
		pkcs11.MechSHA1RSAPKCSPSS,
		pkcs11.MechSHA256RSAPKCSPSS,
		pkcs11.MechSHA384RSAPKCSPSS,
		pkcs11.MechSHA512RSAPKCSPSS:
		if pMech.ulParameterLen != C.sizeof_CK_RSA_PKCS_PSS_PARAMS {
			return pkcs11.Mechanism{}, C.CKR_MECHANISM_PARAM_INVALID
		}
		p := (*C.CK_RSA_PKCS_PSS_PARAMS)(pMech.pParameter)
		m.Parameter = &pkcs11.PSSParams{
			HashAlg: pkcs11.MechanismType(p.hashAlg),
			MGF:     uint64(p.mgf),
			SaltLen: uint64(p.sLen),
		}
	case pkcs11.MechRSAPKCSOAEP:
		if pMech.ulParameterLen != C.sizeof_CK_RSA_PKCS_OAEP_PARAMS {
			return pkcs11.Mechanism{}, C.CKR_MECHANISM_PARAM_INVALID
		}
		p := (*C.CK_RSA_PKCS_OAEP_PARAMS)(pMech.pParameter)
		m.Parameter = &pkcs11.OAEPParams{
			HashAlg: pkcs11.MechanismType(p.hashAlg),
			MGF:     uint64(p.mgf),
			Source:  uint64(p.source),
			Label:   copyCBytes(unsafe.Pointer(p.pSourceData), p.ulSourceDataLen),
		}
	case pkcs11.MechECDH1Derive:
		if pMech.ulParameterLen != C.sizeof_CK_ECDH1_DERIVE_PARAMS {
			return pkcs11.Mechanism{}, C.CKR_MECHANISM_PARAM_INVALID
		}
		p := (*C.CK_ECDH1_DERIVE_PARAMS)(pMech.pParameter)
		m.Parameter = &pkcs11.ECDHParams{
			KDF:        uint64(p.kdf),
			SharedData: copyCBytes(unsafe.Pointer(p.pSharedData), p.ulSharedDataLen),
			PublicData: copyCBytes(unsafe.Pointer(p.pPublicData), p.ulPublicDataLen),
		}
	case pkcs11.MechMLDSA:
		if pMech.ulParameterLen != C.sizeof_CK_SIGN_ADDITIONAL_CONTEXT {
			return pkcs11.Mechanism{}, C.CKR_MECHANISM_PARAM_INVALID
		}
		p := (*C.CK_SIGN_ADDITIONAL_CONTEXT)(pMech.pParameter)
		m.Parameter = &pkcs11.SignAdditionalContext{
			HedgeVariant: uint64(p.hedgeVariant),
			Context:      copyCBytes(unsafe.Pointer(p.pContext), p.ulContextLen),
		}
	default:
		m.Parameter = copyCBytes(unsafe.Pointer(pMech.pParameter), pMech.ulParameterLen)
	}
	return m, C.CKR_OK
}

func outputMaxLen(pOut C.CK_BYTE_PTR, pulOutLen C.CK_ULONG_PTR) (int, C.CK_RV) {
	if pulOutLen == nil {
		return 0, C.CKR_ARGUMENTS_BAD
	}
	if pOut == nil {
		return -1, C.CKR_OK
	}
	return int(*pulOutLen), C.CKR_OK
}

func writeOutput(out []byte, needLen int, err error, pOut C.CK_BYTE_PTR, pulOutLen C.CK_ULONG_PTR) C.CK_RV {
	if err == pkcs11.ErrBufferTooSmall {
		*pulOutLen = C.CK_ULONG(needLen)
		return C.CKR_BUFFER_TOO_SMALL
	}
	if err != nil {
		return rv(err)
	}
	*pulOutLen = C.CK_ULONG(needLen)
	if pOut != nil && len(out) > 0 {
		dst := unsafe.Slice((*byte)(unsafe.Pointer(pOut)), len(out))
		copy(dst, out)
	}
	return C.CKR_OK
}

//export go_C_Initialize
func go_C_Initialize(pInitArgs C.CK_VOID_PTR) C.CK_RV {
	if pInitArgs != nil {
		args := (*C.CK_C_INITIALIZE_ARGS)(pInitArgs)
		if args.pReserved != nil {
			return C.CKR_ARGUMENTS_BAD
		}
		hasCreate := args.CreateMutex != nil
		hasDestroy := args.DestroyMutex != nil
		hasLock := args.LockMutex != nil
		hasUnlock := args.UnlockMutex != nil
		some := hasCreate || hasDestroy || hasLock || hasUnlock
		all := hasCreate && hasDestroy && hasLock && hasUnlock
		if some && !all {
			return C.CKR_ARGUMENTS_BAD
		}
	}

	modMu.Lock()
	defer modMu.Unlock()
	if activeMod != nil {
		return C.CKR_CRYPTOKI_ALREADY_INITIALIZED
	}
	prov := pkcs11.Registered()
	if prov == nil {
		return C.CKR_GENERAL_ERROR
	}
	m := pkcs11.NewModule(prov)
	if err := m.Initialize(); err != nil {
		return rv(err)
	}
	activeMod = m
	return C.CKR_OK
}

//export go_C_Finalize
func go_C_Finalize(pReserved C.CK_VOID_PTR) C.CK_RV {
	if pReserved != nil {
		return C.CKR_ARGUMENTS_BAD
	}
	modMu.Lock()
	m := activeMod
	activeMod = nil
	modMu.Unlock()
	if m == nil {
		return C.CKR_CRYPTOKI_NOT_INITIALIZED
	}
	return rv(m.Finalize())
}

//export go_C_GetInfo
func go_C_GetInfo(pInfo C.CK_INFO_PTR) C.CK_RV {
	if pInfo == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	info, err := m.GetInfo()
	if err != nil {
		return rv(err)
	}
	pInfo.cryptokiVersion = C.CK_VERSION{major: 3, minor: 2}
	copyPaddedUTF8(pInfo.manufacturerID[:], info.ManufacturerID)
	pInfo.flags = 0
	copyPaddedUTF8(pInfo.libraryDescription[:], info.LibraryDescription)
	pInfo.libraryVersion = C.CK_VERSION{
		major: C.CK_BYTE(info.LibraryVersion.Major),
		minor: C.CK_BYTE(info.LibraryVersion.Minor),
	}
	return C.CKR_OK
}

//export go_C_GetSlotList
func go_C_GetSlotList(tokenPresent C.CK_BBOOL, pSlotList C.CK_SLOT_ID_PTR, pulCount C.CK_ULONG_PTR) C.CK_RV {
	if pulCount == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	ids, err := m.GetSlotList(tokenPresent != 0)
	if err != nil {
		return rv(err)
	}
	if pSlotList == nil {
		*pulCount = C.CK_ULONG(len(ids))
		return C.CKR_OK
	}
	if int(*pulCount) < len(ids) {
		*pulCount = C.CK_ULONG(len(ids))
		return C.CKR_BUFFER_TOO_SMALL
	}
	if len(ids) > 0 {
		dst := unsafe.Slice(pSlotList, len(ids))
		for i, id := range ids {
			dst[i] = C.CK_SLOT_ID(id)
		}
	}
	*pulCount = C.CK_ULONG(len(ids))
	return C.CKR_OK
}

//export go_C_GetSlotInfo
func go_C_GetSlotInfo(slotID C.CK_SLOT_ID, pInfo C.CK_SLOT_INFO_PTR) C.CK_RV {
	if pInfo == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	info, err := m.GetSlotInfo(uint64(slotID))
	if err != nil {
		return rv(err)
	}
	copyPaddedUTF8(pInfo.slotDescription[:], info.Description)
	copyPaddedUTF8(pInfo.manufacturerID[:], info.ManufacturerID)
	pInfo.flags = C.CK_FLAGS(info.Flags)
	pInfo.hardwareVersion = C.CK_VERSION{
		major: C.CK_BYTE(info.HardwareVersion.Major),
		minor: C.CK_BYTE(info.HardwareVersion.Minor),
	}
	pInfo.firmwareVersion = C.CK_VERSION{
		major: C.CK_BYTE(info.FirmwareVersion.Major),
		minor: C.CK_BYTE(info.FirmwareVersion.Minor),
	}
	return C.CKR_OK
}

//export go_C_GetTokenInfo
func go_C_GetTokenInfo(slotID C.CK_SLOT_ID, pInfo C.CK_TOKEN_INFO_PTR) C.CK_RV {
	if pInfo == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	info, err := m.GetTokenInfo(uint64(slotID))
	if err != nil {
		return rv(err)
	}
	copyPaddedUTF8(pInfo.label[:], info.Label)
	copyPaddedUTF8(pInfo.manufacturerID[:], info.ManufacturerID)
	copyPaddedUTF8(pInfo.model[:], info.Model)
	copyPaddedChar(pInfo.serialNumber[:], info.SerialNumber)
	pInfo.flags = C.CK_FLAGS(info.Flags)
	pInfo.ulMaxSessionCount = C.CK_EFFECTIVELY_INFINITE
	pInfo.ulSessionCount = C.CK_ULONG(info.SessionCount)
	pInfo.ulMaxRwSessionCount = C.CK_EFFECTIVELY_INFINITE
	pInfo.ulRwSessionCount = C.CK_ULONG(info.RWSessionCount)
	pInfo.ulMaxPinLen = C.CK_ULONG(info.MaxPINLen)
	pInfo.ulMinPinLen = C.CK_ULONG(info.MinPINLen)
	pInfo.ulTotalPublicMemory = C.CK_UNAVAILABLE_INFORMATION
	pInfo.ulFreePublicMemory = C.CK_UNAVAILABLE_INFORMATION
	pInfo.ulTotalPrivateMemory = C.CK_UNAVAILABLE_INFORMATION
	pInfo.ulFreePrivateMemory = C.CK_UNAVAILABLE_INFORMATION
	pInfo.hardwareVersion = C.CK_VERSION{
		major: C.CK_BYTE(info.HardwareVersion.Major),
		minor: C.CK_BYTE(info.HardwareVersion.Minor),
	}
	pInfo.firmwareVersion = C.CK_VERSION{
		major: C.CK_BYTE(info.FirmwareVersion.Major),
		minor: C.CK_BYTE(info.FirmwareVersion.Minor),
	}
	copyPaddedChar(pInfo.utcTime[:], "")
	return C.CKR_OK
}

//export go_C_GetMechanismList
func go_C_GetMechanismList(slotID C.CK_SLOT_ID, pMechanismList C.CK_MECHANISM_TYPE_PTR, pulCount C.CK_ULONG_PTR) C.CK_RV {
	if pulCount == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mechs, err := m.GetMechanismList(uint64(slotID))
	if err != nil {
		return rv(err)
	}
	if pMechanismList == nil {
		*pulCount = C.CK_ULONG(len(mechs))
		return C.CKR_OK
	}
	if int(*pulCount) < len(mechs) {
		*pulCount = C.CK_ULONG(len(mechs))
		return C.CKR_BUFFER_TOO_SMALL
	}
	if len(mechs) > 0 {
		dst := unsafe.Slice(pMechanismList, len(mechs))
		for i, mt := range mechs {
			dst[i] = C.CK_MECHANISM_TYPE(mt)
		}
	}
	*pulCount = C.CK_ULONG(len(mechs))
	return C.CKR_OK
}

//export go_C_GetMechanismInfo
func go_C_GetMechanismInfo(slotID C.CK_SLOT_ID, typ C.CK_MECHANISM_TYPE, pInfo C.CK_MECHANISM_INFO_PTR) C.CK_RV {
	if pInfo == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	info, err := m.GetMechanismInfo(uint64(slotID), pkcs11.MechanismType(typ))
	if err != nil {
		return rv(err)
	}
	pInfo.ulMinKeySize = C.CK_ULONG(info.MinKeySize)
	pInfo.ulMaxKeySize = C.CK_ULONG(info.MaxKeySize)
	pInfo.flags = C.CK_FLAGS(info.Flags)
	return C.CKR_OK
}

//export go_C_InitPIN
func go_C_InitPIN(hSession C.CK_SESSION_HANDLE, pPin C.CK_UTF8CHAR_PTR, ulPinLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	pin := copyCBytes(unsafe.Pointer(pPin), ulPinLen)
	defer clear(pin)
	return rv(m.InitPIN(uint64(hSession), pin))
}

//export go_C_SetPIN
func go_C_SetPIN(
	hSession C.CK_SESSION_HANDLE,
	pOldPin C.CK_UTF8CHAR_PTR, ulOldLen C.CK_ULONG,
	pNewPin C.CK_UTF8CHAR_PTR, ulNewLen C.CK_ULONG,
) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	oldPIN := copyCBytes(unsafe.Pointer(pOldPin), ulOldLen)
	defer clear(oldPIN)
	newPIN := copyCBytes(unsafe.Pointer(pNewPin), ulNewLen)
	defer clear(newPIN)
	return rv(m.SetPIN(uint64(hSession), oldPIN, newPIN))
}

//export go_C_OpenSession
func go_C_OpenSession(slotID C.CK_SLOT_ID, flags C.CK_FLAGS, phSession C.CK_SESSION_HANDLE_PTR) C.CK_RV {
	if phSession == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	h, err := m.OpenSession(uint64(slotID), pkcs11.SessionFlags(flags))
	if err != nil {
		return rv(err)
	}
	*phSession = C.CK_SESSION_HANDLE(h)
	return C.CKR_OK
}

//export go_C_CloseSession
func go_C_CloseSession(hSession C.CK_SESSION_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	return rv(m.CloseSession(uint64(hSession)))
}

//export go_C_CloseAllSessions
func go_C_CloseAllSessions(slotID C.CK_SLOT_ID) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	return rv(m.CloseAllSessions(uint64(slotID)))
}

//export go_C_GetSessionInfo
func go_C_GetSessionInfo(hSession C.CK_SESSION_HANDLE, pInfo C.CK_SESSION_INFO_PTR) C.CK_RV {
	if pInfo == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	info, err := m.GetSessionInfo(uint64(hSession))
	if err != nil {
		return rv(err)
	}
	pInfo.slotID = C.CK_SLOT_ID(info.SlotID)
	pInfo.state = C.CK_STATE(info.State)
	pInfo.flags = C.CK_FLAGS(info.Flags)
	pInfo.ulDeviceError = C.CK_ULONG(info.DeviceError)
	return C.CKR_OK
}

//export go_C_Login
func go_C_Login(hSession C.CK_SESSION_HANDLE, userType C.CK_USER_TYPE, pPin C.CK_UTF8CHAR_PTR, ulPinLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	pin := copyCBytes(unsafe.Pointer(pPin), ulPinLen)
	defer clear(pin)
	return rv(m.Login(uint64(hSession), pkcs11.UserType(userType), pin))
}

//export go_C_Logout
func go_C_Logout(hSession C.CK_SESSION_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	return rv(m.Logout(uint64(hSession)))
}

//export go_C_CreateObject
func go_C_CreateObject(
	hSession C.CK_SESSION_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR,
	ulCount C.CK_ULONG,
	phObject C.CK_OBJECT_HANDLE_PTR,
) C.CK_RV {
	if phObject == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	tmpl, code := parseAttributes(pTemplate, ulCount)
	if code != C.CKR_OK {
		return code
	}
	h, err := m.CreateObject(uint64(hSession), tmpl)
	if err != nil {
		return rv(err)
	}
	*phObject = C.CK_OBJECT_HANDLE(h)
	return C.CKR_OK
}

//export go_C_DestroyObject
func go_C_DestroyObject(hSession C.CK_SESSION_HANDLE, hObject C.CK_OBJECT_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	return rv(m.DestroyObject(uint64(hSession), uint64(hObject)))
}

//export go_C_GetAttributeValue
func go_C_GetAttributeValue(
	hSession C.CK_SESSION_HANDLE,
	hObject C.CK_OBJECT_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR,
	ulCount C.CK_ULONG,
) C.CK_RV {
	if ulCount == 0 {
		return C.CKR_OK
	}
	if pTemplate == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	attrs := unsafe.Slice(pTemplate, int(ulCount))
	types := make([]pkcs11.AttributeType, len(attrs))
	for i, a := range attrs {
		types[i] = pkcs11.AttributeType(a._type)
	}
	results, err := m.GetAttributeValue(uint64(hSession), uint64(hObject), types)
	if results == nil {
		return rv(err)
	}
	retRV := rv(err)
	for i, r := range results {
		if r.Unavailable {
			attrs[i].ulValueLen = C.CK_UNAVAILABLE_INFORMATION
			continue
		}
		if attrs[i].pValue == nil {
			attrs[i].ulValueLen = C.CK_ULONG(len(r.Value))
			continue
		}
		if int(attrs[i].ulValueLen) < len(r.Value) {
			attrs[i].ulValueLen = C.CK_UNAVAILABLE_INFORMATION
			if retRV == C.CKR_OK {
				retRV = C.CKR_BUFFER_TOO_SMALL
			}
			continue
		}
		if len(r.Value) > 0 {
			dst := unsafe.Slice((*byte)(attrs[i].pValue), len(r.Value))
			copy(dst, r.Value)
		}
		attrs[i].ulValueLen = C.CK_ULONG(len(r.Value))
	}
	return retRV
}

//export go_C_FindObjectsInit
func go_C_FindObjectsInit(hSession C.CK_SESSION_HANDLE, pTemplate C.CK_ATTRIBUTE_PTR, ulCount C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	tmpl, code := parseAttributes(pTemplate, ulCount)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.FindObjectsInit(uint64(hSession), tmpl))
}

//export go_C_FindObjects
func go_C_FindObjects(
	hSession C.CK_SESSION_HANDLE,
	phObject C.CK_OBJECT_HANDLE_PTR,
	ulMaxObjectCount C.CK_ULONG,
	pulObjectCount C.CK_ULONG_PTR,
) C.CK_RV {
	if pulObjectCount == nil || (ulMaxObjectCount > 0 && phObject == nil) {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	handles, err := m.FindObjects(uint64(hSession), int(ulMaxObjectCount))
	if err != nil {
		return rv(err)
	}
	if len(handles) > 0 {
		dst := unsafe.Slice(phObject, len(handles))
		for i, h := range handles {
			dst[i] = C.CK_OBJECT_HANDLE(h)
		}
	}
	*pulObjectCount = C.CK_ULONG(len(handles))
	return C.CKR_OK
}

//export go_C_FindObjectsFinal
func go_C_FindObjectsFinal(hSession C.CK_SESSION_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	return rv(m.FindObjectsFinal(uint64(hSession)))
}

//export go_C_EncryptInit
func go_C_EncryptInit(hSession C.CK_SESSION_HANDLE, pMechanism C.CK_MECHANISM_PTR, hKey C.CK_OBJECT_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.EncryptInit(uint64(hSession), mech, uint64(hKey)))
}

//export go_C_Encrypt
func go_C_Encrypt(
	hSession C.CK_SESSION_HANDLE,
	pData C.CK_BYTE_PTR, ulDataLen C.CK_ULONG,
	pEncryptedData C.CK_BYTE_PTR, pulEncryptedDataLen C.CK_ULONG_PTR,
) C.CK_RV {
	maxLen, code := outputMaxLen(pEncryptedData, pulEncryptedDataLen)
	if code != C.CKR_OK {
		return code
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	in := copyCBytes(unsafe.Pointer(pData), ulDataLen)
	out, needLen, err := m.EncryptBuf(uint64(hSession), in, maxLen)
	return writeOutput(out, needLen, err, pEncryptedData, pulEncryptedDataLen)
}

//export go_C_DecryptInit
func go_C_DecryptInit(hSession C.CK_SESSION_HANDLE, pMechanism C.CK_MECHANISM_PTR, hKey C.CK_OBJECT_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.DecryptInit(uint64(hSession), mech, uint64(hKey)))
}

//export go_C_Decrypt
func go_C_Decrypt(
	hSession C.CK_SESSION_HANDLE,
	pEncryptedData C.CK_BYTE_PTR, ulEncryptedDataLen C.CK_ULONG,
	pData C.CK_BYTE_PTR, pulDataLen C.CK_ULONG_PTR,
) C.CK_RV {
	maxLen, code := outputMaxLen(pData, pulDataLen)
	if code != C.CKR_OK {
		return code
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	in := copyCBytes(unsafe.Pointer(pEncryptedData), ulEncryptedDataLen)
	out, needLen, err := m.DecryptBuf(uint64(hSession), in, maxLen)
	return writeOutput(out, needLen, err, pData, pulDataLen)
}

//export go_C_DigestInit
func go_C_DigestInit(hSession C.CK_SESSION_HANDLE, pMechanism C.CK_MECHANISM_PTR) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.DigestInit(uint64(hSession), mech))
}

//export go_C_Digest
func go_C_Digest(
	hSession C.CK_SESSION_HANDLE,
	pData C.CK_BYTE_PTR, ulDataLen C.CK_ULONG,
	pDigest C.CK_BYTE_PTR, pulDigestLen C.CK_ULONG_PTR,
) C.CK_RV {
	maxLen, code := outputMaxLen(pDigest, pulDigestLen)
	if code != C.CKR_OK {
		return code
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	in := copyCBytes(unsafe.Pointer(pData), ulDataLen)
	out, needLen, err := m.DigestBuf(uint64(hSession), in, maxLen)
	return writeOutput(out, needLen, err, pDigest, pulDigestLen)
}

//export go_C_DigestUpdate
func go_C_DigestUpdate(hSession C.CK_SESSION_HANDLE, pPart C.CK_BYTE_PTR, ulPartLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	part := copyCBytes(unsafe.Pointer(pPart), ulPartLen)
	return rv(m.DigestUpdate(uint64(hSession), part))
}

//export go_C_DigestFinal
func go_C_DigestFinal(hSession C.CK_SESSION_HANDLE, pDigest C.CK_BYTE_PTR, pulDigestLen C.CK_ULONG_PTR) C.CK_RV {
	maxLen, code := outputMaxLen(pDigest, pulDigestLen)
	if code != C.CKR_OK {
		return code
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	out, needLen, err := m.DigestFinalBuf(uint64(hSession), maxLen)
	return writeOutput(out, needLen, err, pDigest, pulDigestLen)
}

//export go_C_SignInit
func go_C_SignInit(hSession C.CK_SESSION_HANDLE, pMechanism C.CK_MECHANISM_PTR, hKey C.CK_OBJECT_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.SignInit(uint64(hSession), mech, uint64(hKey)))
}

//export go_C_Sign
func go_C_Sign(
	hSession C.CK_SESSION_HANDLE,
	pData C.CK_BYTE_PTR, ulDataLen C.CK_ULONG,
	pSignature C.CK_BYTE_PTR, pulSignatureLen C.CK_ULONG_PTR,
) C.CK_RV {
	maxLen, code := outputMaxLen(pSignature, pulSignatureLen)
	if code != C.CKR_OK {
		return code
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	in := copyCBytes(unsafe.Pointer(pData), ulDataLen)
	out, needLen, err := m.SignBuf(uint64(hSession), in, maxLen)
	return writeOutput(out, needLen, err, pSignature, pulSignatureLen)
}

//export go_C_SignUpdate
func go_C_SignUpdate(hSession C.CK_SESSION_HANDLE, pPart C.CK_BYTE_PTR, ulPartLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	part := copyCBytes(unsafe.Pointer(pPart), ulPartLen)
	return rv(m.SignUpdate(uint64(hSession), part))
}

//export go_C_SignFinal
func go_C_SignFinal(hSession C.CK_SESSION_HANDLE, pSignature C.CK_BYTE_PTR, pulSignatureLen C.CK_ULONG_PTR) C.CK_RV {
	maxLen, code := outputMaxLen(pSignature, pulSignatureLen)
	if code != C.CKR_OK {
		return code
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	out, needLen, err := m.SignFinalBuf(uint64(hSession), maxLen)
	return writeOutput(out, needLen, err, pSignature, pulSignatureLen)
}

//export go_C_VerifyInit
func go_C_VerifyInit(hSession C.CK_SESSION_HANDLE, pMechanism C.CK_MECHANISM_PTR, hKey C.CK_OBJECT_HANDLE) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.VerifyInit(uint64(hSession), mech, uint64(hKey)))
}

//export go_C_Verify
func go_C_Verify(
	hSession C.CK_SESSION_HANDLE,
	pData C.CK_BYTE_PTR, ulDataLen C.CK_ULONG,
	pSignature C.CK_BYTE_PTR, ulSignatureLen C.CK_ULONG,
) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	data := copyCBytes(unsafe.Pointer(pData), ulDataLen)
	sig := copyCBytes(unsafe.Pointer(pSignature), ulSignatureLen)
	return rv(m.Verify(uint64(hSession), data, sig))
}

//export go_C_VerifyUpdate
func go_C_VerifyUpdate(hSession C.CK_SESSION_HANDLE, pPart C.CK_BYTE_PTR, ulPartLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	part := copyCBytes(unsafe.Pointer(pPart), ulPartLen)
	return rv(m.VerifyUpdate(uint64(hSession), part))
}

//export go_C_VerifyFinal
func go_C_VerifyFinal(hSession C.CK_SESSION_HANDLE, pSignature C.CK_BYTE_PTR, ulSignatureLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	sig := copyCBytes(unsafe.Pointer(pSignature), ulSignatureLen)
	return rv(m.VerifyFinal(uint64(hSession), sig))
}

//export go_C_GenerateKeyPair
func go_C_GenerateKeyPair(
	hSession C.CK_SESSION_HANDLE,
	pMechanism C.CK_MECHANISM_PTR,
	pPublicKeyTemplate C.CK_ATTRIBUTE_PTR, ulPublicKeyAttributeCount C.CK_ULONG,
	pPrivateKeyTemplate C.CK_ATTRIBUTE_PTR, ulPrivateKeyAttributeCount C.CK_ULONG,
	phPublicKey C.CK_OBJECT_HANDLE_PTR, phPrivateKey C.CK_OBJECT_HANDLE_PTR,
) C.CK_RV {
	if phPublicKey == nil || phPrivateKey == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	pubTmpl, code := parseAttributes(pPublicKeyTemplate, ulPublicKeyAttributeCount)
	if code != C.CKR_OK {
		return code
	}
	privTmpl, code := parseAttributes(pPrivateKeyTemplate, ulPrivateKeyAttributeCount)
	if code != C.CKR_OK {
		return code
	}
	hPub, hPriv, err := m.GenerateKeyPair(uint64(hSession), mech, pubTmpl, privTmpl)
	if err != nil {
		return rv(err)
	}
	*phPublicKey = C.CK_OBJECT_HANDLE(hPub)
	*phPrivateKey = C.CK_OBJECT_HANDLE(hPriv)
	return C.CKR_OK
}

//export go_C_DeriveKey
func go_C_DeriveKey(
	hSession C.CK_SESSION_HANDLE,
	pMechanism C.CK_MECHANISM_PTR,
	hBaseKey C.CK_OBJECT_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR, ulAttributeCount C.CK_ULONG,
	phKey C.CK_OBJECT_HANDLE_PTR,
) C.CK_RV {
	if phKey == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	tmpl, code := parseAttributes(pTemplate, ulAttributeCount)
	if code != C.CKR_OK {
		return code
	}
	hKey, err := m.DeriveKey(uint64(hSession), mech, uint64(hBaseKey), tmpl)
	if err != nil {
		return rv(err)
	}
	*phKey = C.CK_OBJECT_HANDLE(hKey)
	return C.CKR_OK
}

//export go_C_SeedRandom
func go_C_SeedRandom(hSession C.CK_SESSION_HANDLE, pSeed C.CK_BYTE_PTR, ulSeedLen C.CK_ULONG) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	seed := copyCBytes(unsafe.Pointer(pSeed), ulSeedLen)
	return rv(m.SeedRandom(uint64(hSession), seed))
}

//export go_C_GenerateRandom
func go_C_GenerateRandom(hSession C.CK_SESSION_HANDLE, randomData C.CK_BYTE_PTR, ulRandomLen C.CK_ULONG) C.CK_RV {
	if ulRandomLen == 0 {
		return C.CKR_OK
	}
	if randomData == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	buf := make([]byte, int(ulRandomLen))
	if err := m.GenerateRandom(uint64(hSession), buf); err != nil {
		return rv(err)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(randomData)), len(buf))
	copy(dst, buf)
	return C.CKR_OK
}

//export go_C_SessionCancel
func go_C_SessionCancel(hSession C.CK_SESSION_HANDLE, flags C.CK_FLAGS) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	return rv(m.SessionCancel(uint64(hSession), uint64(flags)))
}

//export go_C_EncapsulateKey
func go_C_EncapsulateKey(
	hSession C.CK_SESSION_HANDLE,
	pMechanism C.CK_MECHANISM_PTR,
	hPublicKey C.CK_OBJECT_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR, ulAttributeCount C.CK_ULONG,
	pCiphertext C.CK_BYTE_PTR, pulCiphertextLen C.CK_ULONG_PTR,
	phKey C.CK_OBJECT_HANDLE_PTR,
) C.CK_RV {
	if pulCiphertextLen == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	size, err := m.EncapsulateKeySize(uint64(hSession), mech, uint64(hPublicKey))
	if err != nil {
		return rv(err)
	}
	if pCiphertext == nil {
		*pulCiphertextLen = C.CK_ULONG(size)
		return C.CKR_OK
	}
	if phKey == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	if int(*pulCiphertextLen) < size {
		*pulCiphertextLen = C.CK_ULONG(size)
		return C.CKR_BUFFER_TOO_SMALL
	}
	tmpl, code := parseAttributes(pTemplate, ulAttributeCount)
	if code != C.CKR_OK {
		return code
	}
	ct, hKey, err := m.EncapsulateKey(uint64(hSession), mech, uint64(hPublicKey), tmpl)
	if err != nil {
		return rv(err)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(pCiphertext)), len(ct))
	copy(dst, ct)
	*pulCiphertextLen = C.CK_ULONG(len(ct))
	*phKey = C.CK_OBJECT_HANDLE(hKey)
	return C.CKR_OK
}

//export go_C_DecapsulateKey
func go_C_DecapsulateKey(
	hSession C.CK_SESSION_HANDLE,
	pMechanism C.CK_MECHANISM_PTR,
	hPrivateKey C.CK_OBJECT_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR, ulAttributeCount C.CK_ULONG,
	pCiphertext C.CK_BYTE_PTR, ulCiphertextLen C.CK_ULONG,
	phKey C.CK_OBJECT_HANDLE_PTR,
) C.CK_RV {
	if phKey == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	mech, code := parseMechanism(pMechanism)
	if code != C.CKR_OK {
		return code
	}
	tmpl, code := parseAttributes(pTemplate, ulAttributeCount)
	if code != C.CKR_OK {
		return code
	}
	ct := copyCBytes(unsafe.Pointer(pCiphertext), ulCiphertextLen)
	hKey, err := m.DecapsulateKey(uint64(hSession), mech, uint64(hPrivateKey), tmpl, ct)
	if err != nil {
		return rv(err)
	}
	*phKey = C.CK_OBJECT_HANDLE(hKey)
	return C.CKR_OK
}

//export go_C_InitToken
func go_C_InitToken(
	slotID C.CK_SLOT_ID,
	pPin C.CK_UTF8CHAR_PTR, ulPinLen C.CK_ULONG,
	pLabel C.CK_UTF8CHAR_PTR,
) C.CK_RV {
	if pLabel == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	pin := copyCBytes(unsafe.Pointer(pPin), ulPinLen)
	defer clear(pin)
	rawLabel := copyCBytes(unsafe.Pointer(pLabel), 32)
	label := strings.TrimRight(string(rawLabel), " \x00")
	return rv(m.InitToken(uint64(slotID), pin, label))
}

//export go_C_CopyObject
func go_C_CopyObject(
	hSession C.CK_SESSION_HANDLE,
	hObject C.CK_OBJECT_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR, ulCount C.CK_ULONG,
	phNewObject C.CK_OBJECT_HANDLE_PTR,
) C.CK_RV {
	if phNewObject == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	tmpl, code := parseAttributes(pTemplate, ulCount)
	if code != C.CKR_OK {
		return code
	}
	hNew, err := m.CopyObject(uint64(hSession), uint64(hObject), tmpl)
	if err != nil {
		return rv(err)
	}
	*phNewObject = C.CK_OBJECT_HANDLE(hNew)
	return C.CKR_OK
}

//export go_C_GetObjectSize
func go_C_GetObjectSize(
	hSession C.CK_SESSION_HANDLE,
	hObject C.CK_OBJECT_HANDLE,
	pulSize C.CK_ULONG_PTR,
) C.CK_RV {
	if pulSize == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	sz, err := m.GetObjectSize(uint64(hSession), uint64(hObject))
	if err != nil {
		return rv(err)
	}
	*pulSize = C.CK_ULONG(sz)
	return C.CKR_OK
}

//export go_C_SetAttributeValue
func go_C_SetAttributeValue(
	hSession C.CK_SESSION_HANDLE,
	hObject C.CK_OBJECT_HANDLE,
	pTemplate C.CK_ATTRIBUTE_PTR, ulCount C.CK_ULONG,
) C.CK_RV {
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	tmpl, code := parseAttributes(pTemplate, ulCount)
	if code != C.CKR_OK {
		return code
	}
	return rv(m.SetAttributeValue(uint64(hSession), uint64(hObject), tmpl))
}

//export go_C_WaitForSlotEvent
func go_C_WaitForSlotEvent(
	flags C.CK_FLAGS,
	pSlot C.CK_SLOT_ID_PTR,
	pReserved C.CK_VOID_PTR,
) C.CK_RV {
	if pReserved != nil || pSlot == nil {
		return C.CKR_ARGUMENTS_BAD
	}
	m, code := getModule()
	if code != C.CKR_OK {
		return code
	}
	slotID, err := m.WaitForSlotEvent(uint64(flags))
	if err != nil {
		return rv(err)
	}
	*pSlot = C.CK_SLOT_ID(slotID)
	return C.CKR_OK
}

