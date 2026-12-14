// Package client loads and drives any PKCS#11 v3.2 or v2.40 C shared-library
// module (.so, .dylib, .dll) from Go using the vendored OASIS PKCS#11 v3.20
// headers.
//
// Call [Open] to load a module, inspect slots and tokens, open a [Session],
// and perform low-level Cryptoki calls or wrap handles into standard Go
// [crypto.Signer], [crypto.Decrypter], ECDH, ML-DSA, and ML-KEM adapters.
package client

/*
#cgo CFLAGS: -I${SRCDIR}/../cabi/include
#cgo linux LDFLAGS: -ldl
#include "client_bridge.h"
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"github.com/smartcard-go/pkcs11"
)

// ObjectHandle identifies an object within an open PKCS#11 [Session].
type ObjectHandle uint64

// Module represents a loaded and initialized PKCS#11 shared-library module.
type Module struct {
	mu     sync.Mutex
	ctx    *C.p11_client_ctx
	path   string
	closed bool
}

// Open dynamically loads the PKCS#11 module at path, binds its PKCS#11 v3.2
// interface (falling back to v2.40 C_GetFunctionList), and calls C_Initialize.
func Open(path string) (*Module, error) {
	if path == "" {
		return nil, errors.New("pkcs11/client: empty module path")
	}
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var ctx *C.p11_client_ctx
	var initRV C.CK_RV
	var errBuf [512]C.char
	rc := C.p11_open(cPath, &ctx, &initRV, &errBuf[0], C.size_t(len(errBuf)))
	if rc == -1 {
		return nil, fmt.Errorf("pkcs11/client: load %q: %s", path, C.GoString(&errBuf[0]))
	}
	if rc != 0 {
		return nil, fmt.Errorf("pkcs11/client: initialize %q: %w", path, pkcs11.RV(initRV))
	}
	return &Module{ctx: ctx, path: path}, nil
}

// Path returns the filesystem path of the loaded PKCS#11 module.
func (m *Module) Path() string { return m.path }

// HasV32 reports whether the module provided a PKCS#11 v3.2 function list via
// C_GetInterface (required for C_EncapsulateKey / C_DecapsulateKey).
func (m *Module) HasV32() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closed && m.ctx != nil && m.ctx.has_v32 != 0
}

// Close finalizes the PKCS#11 module (if initialized by [Open]) and unloads it.
func (m *Module) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx == nil {
		return nil
	}
	rv := pkcs11.RV(C.p11_close(m.ctx))
	m.ctx = nil
	m.closed = true
	if rv != pkcs11.OK {
		return rv
	}
	return nil
}

func (m *Module) checkOpen() (*C.p11_client_ctx, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx == nil {
		return nil, pkcs11.ErrCryptokiNotInitialized
	}
	return m.ctx, nil
}

// Info calls C_GetInfo.
func (m *Module) Info() (pkcs11.LibraryInfo, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return pkcs11.LibraryInfo{}, err
	}
	var info C.CK_INFO
	if rv := pkcs11.RV(C.p11_get_info(ctx, &info)); rv != pkcs11.OK {
		return pkcs11.LibraryInfo{}, rv
	}
	return pkcs11.LibraryInfo{
		ManufacturerID:     ckString(unsafe.Pointer(&info.manufacturerID[0]), len(info.manufacturerID)),
		LibraryDescription: ckString(unsafe.Pointer(&info.libraryDescription[0]), len(info.libraryDescription)),
		LibraryVersion: pkcs11.Version{
			Major: uint8(info.libraryVersion.major),
			Minor: uint8(info.libraryVersion.minor),
		},
	}, nil
}

// Slots calls C_GetSlotList.
func (m *Module) Slots(tokenPresent bool) ([]uint64, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return nil, err
	}
	var tp C.CK_BBOOL
	if tokenPresent {
		tp = 1
	}
	var count C.CK_ULONG
	if rv := pkcs11.RV(C.p11_get_slot_list(ctx, tp, nil, &count)); rv != pkcs11.OK {
		return nil, rv
	}
	if count == 0 {
		return nil, nil
	}
	cSlots := make([]C.CK_SLOT_ID, int(count))
	if rv := pkcs11.RV(C.p11_get_slot_list(ctx, tp, &cSlots[0], &count)); rv != pkcs11.OK {
		return nil, rv
	}
	out := make([]uint64, int(count))
	for i := range out {
		out[i] = uint64(cSlots[i])
	}
	return out, nil
}

// SlotInfo calls C_GetSlotInfo.
func (m *Module) SlotInfo(slotID uint64) (pkcs11.SlotInfo, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return pkcs11.SlotInfo{}, err
	}
	var info C.CK_SLOT_INFO
	if rv := pkcs11.RV(C.p11_get_slot_info(ctx, C.CK_SLOT_ID(slotID), &info)); rv != pkcs11.OK {
		return pkcs11.SlotInfo{}, rv
	}
	return pkcs11.SlotInfo{
		Description:    ckString(unsafe.Pointer(&info.slotDescription[0]), len(info.slotDescription)),
		ManufacturerID: ckString(unsafe.Pointer(&info.manufacturerID[0]), len(info.manufacturerID)),
		Flags:          pkcs11.SlotFlags(info.flags),
		HardwareVersion: pkcs11.Version{
			Major: uint8(info.hardwareVersion.major),
			Minor: uint8(info.hardwareVersion.minor),
		},
		FirmwareVersion: pkcs11.Version{
			Major: uint8(info.firmwareVersion.major),
			Minor: uint8(info.firmwareVersion.minor),
		},
	}, nil
}

// TokenInfo calls C_GetTokenInfo.
func (m *Module) TokenInfo(slotID uint64) (pkcs11.TokenInfo, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return pkcs11.TokenInfo{}, err
	}
	var info C.CK_TOKEN_INFO
	if rv := pkcs11.RV(C.p11_get_token_info(ctx, C.CK_SLOT_ID(slotID), &info)); rv != pkcs11.OK {
		return pkcs11.TokenInfo{}, rv
	}
	return pkcs11.TokenInfo{
		Label:          ckString(unsafe.Pointer(&info.label[0]), len(info.label)),
		ManufacturerID: ckString(unsafe.Pointer(&info.manufacturerID[0]), len(info.manufacturerID)),
		Model:          ckString(unsafe.Pointer(&info.model[0]), len(info.model)),
		SerialNumber:   ckString(unsafe.Pointer(&info.serialNumber[0]), len(info.serialNumber)),
		Flags:          pkcs11.TokenFlags(info.flags),
		SessionCount:   uint64(info.ulSessionCount),
		RWSessionCount: uint64(info.ulRwSessionCount),
		MinPINLen:      uint64(info.ulMinPinLen),
		MaxPINLen:      uint64(info.ulMaxPinLen),
		HardwareVersion: pkcs11.Version{
			Major: uint8(info.hardwareVersion.major),
			Minor: uint8(info.hardwareVersion.minor),
		},
		FirmwareVersion: pkcs11.Version{
			Major: uint8(info.firmwareVersion.major),
			Minor: uint8(info.firmwareVersion.minor),
		},
	}, nil
}

// Mechanisms calls C_GetMechanismList.
func (m *Module) Mechanisms(slotID uint64) ([]pkcs11.MechanismType, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return nil, err
	}
	var count C.CK_ULONG
	if rv := pkcs11.RV(C.p11_get_mechanism_list(ctx, C.CK_SLOT_ID(slotID), nil, &count)); rv != pkcs11.OK {
		return nil, rv
	}
	if count == 0 {
		return nil, nil
	}
	cMechs := make([]C.CK_MECHANISM_TYPE, int(count))
	if rv := pkcs11.RV(C.p11_get_mechanism_list(ctx, C.CK_SLOT_ID(slotID), &cMechs[0], &count)); rv != pkcs11.OK {
		return nil, rv
	}
	out := make([]pkcs11.MechanismType, int(count))
	for i := range out {
		out[i] = pkcs11.MechanismType(cMechs[i])
	}
	return out, nil
}

// MechanismInfo calls C_GetMechanismInfo.
func (m *Module) MechanismInfo(slotID uint64, mech pkcs11.MechanismType) (pkcs11.MechanismInfo, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return pkcs11.MechanismInfo{}, err
	}
	var info C.CK_MECHANISM_INFO
	if rv := pkcs11.RV(C.p11_get_mechanism_info(ctx, C.CK_SLOT_ID(slotID), C.CK_MECHANISM_TYPE(mech), &info)); rv != pkcs11.OK {
		return pkcs11.MechanismInfo{}, rv
	}
	return pkcs11.MechanismInfo{
		Type:       mech,
		MinKeySize: uint64(info.ulMinKeySize),
		MaxKeySize: uint64(info.ulMaxKeySize),
		Flags:      pkcs11.MechanismFlags(info.flags),
	}, nil
}

// OpenSession calls C_OpenSession. [pkcs11.SessionSerialSession] is always set.
func (m *Module) OpenSession(slotID uint64, flags pkcs11.SessionFlags) (*Session, error) {
	ctx, err := m.checkOpen()
	if err != nil {
		return nil, err
	}
	flags |= pkcs11.SessionSerialSession
	var handle C.CK_SESSION_HANDLE
	if rv := pkcs11.RV(C.p11_open_session(ctx, C.CK_SLOT_ID(slotID), C.CK_FLAGS(flags), &handle)); rv != pkcs11.OK {
		return nil, rv
	}
	return &Session{
		mod:    m,
		slotID: slotID,
		handle: handle,
	}, nil
}

// Session represents an open PKCS#11 session. Methods on Session serialize
// Cryptoki operations safely for concurrent use by multiple goroutines.
type Session struct {
	mu     sync.Mutex
	mod    *Module
	slotID uint64
	handle C.CK_SESSION_HANDLE
	closed bool
}

// SlotID returns the slot ID this session was opened on.
func (s *Session) SlotID() uint64 { return s.slotID }

// Module returns the parent [Module].
func (s *Session) Module() *Module { return s.mod }

func (s *Session) ctxLocked() (*C.p11_client_ctx, error) {
	if s.closed {
		return nil, pkcs11.ErrSessionClosed
	}
	return s.mod.checkOpen()
}

// Close calls C_CloseSession.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	ctx, err := s.mod.checkOpen()
	s.closed = true
	if err != nil {
		return nil
	}
	if rv := pkcs11.RV(C.p11_close_session(ctx, s.handle)); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// Info calls C_GetSessionInfo.
func (s *Session) Info() (pkcs11.SessionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return pkcs11.SessionInfo{}, err
	}
	var info C.CK_SESSION_INFO
	if rv := pkcs11.RV(C.p11_get_session_info(ctx, s.handle, &info)); rv != pkcs11.OK {
		return pkcs11.SessionInfo{}, rv
	}
	return pkcs11.SessionInfo{
		SlotID:      uint64(info.slotID),
		State:       pkcs11.SessionState(info.state),
		Flags:       pkcs11.SessionFlags(info.flags),
		DeviceError: uint64(info.ulDeviceError),
	}, nil
}

// Login calls C_Login.
func (s *Session) Login(user pkcs11.UserType, pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return err
	}
	var p *C.CK_UTF8CHAR
	if len(pin) > 0 {
		p = (*C.CK_UTF8CHAR)(unsafe.Pointer(&pin[0]))
	}
	if rv := pkcs11.RV(C.p11_login(ctx, s.handle, C.CK_USER_TYPE(user), p, C.CK_ULONG(len(pin)))); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// Logout calls C_Logout.
func (s *Session) Logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return err
	}
	if rv := pkcs11.RV(C.p11_logout(ctx, s.handle)); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// SetPIN calls C_SetPIN.
func (s *Session) SetPIN(oldPIN, newPIN []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return err
	}
	var pOld, pNew *C.CK_UTF8CHAR
	if len(oldPIN) > 0 {
		pOld = (*C.CK_UTF8CHAR)(unsafe.Pointer(&oldPIN[0]))
	}
	if len(newPIN) > 0 {
		pNew = (*C.CK_UTF8CHAR)(unsafe.Pointer(&newPIN[0]))
	}
	if rv := pkcs11.RV(C.p11_set_pin(ctx, s.handle, pOld, C.CK_ULONG(len(oldPIN)), pNew, C.CK_ULONG(len(newPIN)))); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// FindObjects runs C_FindObjectsInit / C_FindObjects / C_FindObjectsFinal and
// returns all matching object handles.
func (s *Session) FindObjects(template ...pkcs11.Attribute) ([]ObjectHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, err
	}
	cTmpl, n := buildCAttrs(template)
	defer C.p11_attrs_free(cTmpl, n)

	if rv := pkcs11.RV(C.p11_find_objects_init(ctx, s.handle, cTmpl, C.CK_ULONG(n))); rv != pkcs11.OK {
		return nil, rv
	}
	defer C.p11_find_objects_final(ctx, s.handle)

	var out []ObjectHandle
	var chunk [64]C.CK_OBJECT_HANDLE
	for {
		var found C.CK_ULONG
		if rv := pkcs11.RV(C.p11_find_objects(ctx, s.handle, &chunk[0], C.CK_ULONG(len(chunk)), &found)); rv != pkcs11.OK {
			return nil, rv
		}
		if found == 0 {
			break
		}
		for i := range int(found) {
			out = append(out, ObjectHandle(chunk[i]))
		}
	}
	return out, nil
}

// GetAttributes calls C_GetAttributeValue twice (size probe then value read).
// Per PKCS#11, partial results (such as ErrAttributeSensitive or
// ErrAttributeTypeInvalid) still populate all readable attributes alongside the
// returned error.
func (s *Session) GetAttributes(obj ObjectHandle, types ...pkcs11.AttributeType) ([]pkcs11.AttrResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, err
	}
	if len(types) == 0 {
		return nil, nil
	}
	n := C.size_t(len(types))
	cAttrs := C.p11_attrs_alloc(n)
	if cAttrs == nil {
		return nil, pkcs11.ErrHostMemory
	}
	defer C.p11_attrs_free(cAttrs, n)

	for i, typ := range types {
		C.p11_attr_set_query(cAttrs, C.size_t(i), C.CK_ATTRIBUTE_TYPE(typ))
	}

	probeRV := pkcs11.RV(C.p11_get_attribute_value(ctx, s.handle, C.CK_OBJECT_HANDLE(obj), cAttrs, C.CK_ULONG(n)))
	if probeRV != pkcs11.OK && probeRV != pkcs11.ErrAttributeSensitive && probeRV != pkcs11.ErrAttributeTypeInvalid {
		return nil, probeRV
	}

	needSecond := false
	for i := range types {
		l := C.p11_attr_len(cAttrs, C.size_t(i))
		if l != C.CK_UNAVAILABLE_INFORMATION && l > 0 {
			if C.p11_attr_alloc_buf(cAttrs, C.size_t(i)) != 0 {
				return nil, pkcs11.ErrHostMemory
			}
			needSecond = true
		}
	}

	readRV := probeRV
	if needSecond {
		readRV = pkcs11.RV(C.p11_get_attribute_value(ctx, s.handle, C.CK_OBJECT_HANDLE(obj), cAttrs, C.CK_ULONG(n)))
		if readRV != pkcs11.OK && readRV != pkcs11.ErrAttributeSensitive && readRV != pkcs11.ErrAttributeTypeInvalid {
			return nil, readRV
		}
	}

	res := make([]pkcs11.AttrResult, len(types))
	for i, typ := range types {
		res[i].Type = typ
		l := C.p11_attr_len(cAttrs, C.size_t(i))
		if l == C.CK_UNAVAILABLE_INFORMATION {
			res[i].Unavailable = true
			continue
		}
		if l > 0 {
			ptr := C.p11_attr_ptr(cAttrs, C.size_t(i))
			if ptr != nil {
				res[i].Value = C.GoBytes(ptr, C.int(l))
			}
		} else {
			res[i].Value = []byte{}
		}
	}
	if readRV != pkcs11.OK {
		return res, readRV
	}
	return res, nil
}

// GetAttribute is a convenience wrapper around [Session.GetAttributes] for a
// single attribute.
func (s *Session) GetAttribute(obj ObjectHandle, typ pkcs11.AttributeType) ([]byte, error) {
	res, err := s.GetAttributes(obj, typ)
	if err != nil {
		return nil, err
	}
	if len(res) == 0 || res[0].Unavailable {
		return nil, pkcs11.ErrAttributeTypeInvalid
	}
	return res[0].Value, nil
}

// SetAttributes calls C_SetAttributeValue.
func (s *Session) SetAttributes(obj ObjectHandle, attrs ...pkcs11.Attribute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return err
	}
	cAttrs, n := buildCAttrs(attrs)
	defer C.p11_attrs_free(cAttrs, n)

	if rv := pkcs11.RV(C.p11_set_attribute_value(ctx, s.handle, C.CK_OBJECT_HANDLE(obj), cAttrs, C.CK_ULONG(n))); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// CreateObject calls C_CreateObject.
func (s *Session) CreateObject(template ...pkcs11.Attribute) (ObjectHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return 0, err
	}
	cTmpl, n := buildCAttrs(template)
	defer C.p11_attrs_free(cTmpl, n)

	var handle C.CK_OBJECT_HANDLE
	if rv := pkcs11.RV(C.p11_create_object(ctx, s.handle, cTmpl, C.CK_ULONG(n), &handle)); rv != pkcs11.OK {
		return 0, rv
	}
	return ObjectHandle(handle), nil
}

// DestroyObject calls C_DestroyObject.
func (s *Session) DestroyObject(obj ObjectHandle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return err
	}
	if rv := pkcs11.RV(C.p11_destroy_object(ctx, s.handle, C.CK_OBJECT_HANDLE(obj))); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// GenerateKeyPair calls C_GenerateKeyPair.
func (s *Session) GenerateKeyPair(mech pkcs11.Mechanism, pubTemplate, privTemplate []pkcs11.Attribute) (ObjectHandle, ObjectHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return 0, 0, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return 0, 0, err
	}
	defer C.p11_mech_free(&cMech, kind)

	cPub, nPub := buildCAttrs(pubTemplate)
	defer C.p11_attrs_free(cPub, nPub)
	cPriv, nPriv := buildCAttrs(privTemplate)
	defer C.p11_attrs_free(cPriv, nPriv)

	var hPub, hPriv C.CK_OBJECT_HANDLE
	if rv := pkcs11.RV(C.p11_generate_key_pair(ctx, s.handle, &cMech, cPub, C.CK_ULONG(nPub), cPriv, C.CK_ULONG(nPriv), &hPub, &hPriv)); rv != pkcs11.OK {
		return 0, 0, rv
	}
	return ObjectHandle(hPub), ObjectHandle(hPriv), nil
}

// Sign calls C_SignInit + C_Sign (with automatic size probing).
func (s *Session) Sign(mech pkcs11.Mechanism, key ObjectHandle, data []byte) ([]byte, error) {
	return s.signWithContextPIN(mech, key, data, nil)
}

func (s *Session) signWithContextPIN(mech pkcs11.Mechanism, key ObjectHandle, data, ctxPIN []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return nil, err
	}
	defer C.p11_mech_free(&cMech, kind)

	if rv := pkcs11.RV(C.p11_sign_init(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(key))); rv != pkcs11.OK {
		return nil, rv
	}
	if len(ctxPIN) > 0 {
		p := (*C.CK_UTF8CHAR)(unsafe.Pointer(&ctxPIN[0]))
		if rv := pkcs11.RV(C.p11_login(ctx, s.handle, C.CKU_CONTEXT_SPECIFIC, p, C.CK_ULONG(len(ctxPIN)))); rv != pkcs11.OK {
			return nil, rv
		}
	}

	var pData *C.CK_BYTE
	if len(data) > 0 {
		pData = (*C.CK_BYTE)(unsafe.Pointer(&data[0]))
	}
	var sigLen C.CK_ULONG
	if rv := pkcs11.RV(C.p11_sign(ctx, s.handle, pData, C.CK_ULONG(len(data)), nil, &sigLen)); rv != pkcs11.OK {
		return nil, rv
	}
	sig := make([]byte, int(sigLen))
	var pSig *C.CK_BYTE
	if len(sig) > 0 {
		pSig = (*C.CK_BYTE)(unsafe.Pointer(&sig[0]))
	}
	if rv := pkcs11.RV(C.p11_sign(ctx, s.handle, pData, C.CK_ULONG(len(data)), pSig, &sigLen)); rv != pkcs11.OK {
		return nil, rv
	}
	return sig[:int(sigLen)], nil
}

// Verify calls C_VerifyInit + C_Verify.
func (s *Session) Verify(mech pkcs11.Mechanism, key ObjectHandle, data, sig []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return err
	}
	defer C.p11_mech_free(&cMech, kind)

	if rv := pkcs11.RV(C.p11_verify_init(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(key))); rv != pkcs11.OK {
		return rv
	}
	var pData, pSig *C.CK_BYTE
	if len(data) > 0 {
		pData = (*C.CK_BYTE)(unsafe.Pointer(&data[0]))
	}
	if len(sig) > 0 {
		pSig = (*C.CK_BYTE)(unsafe.Pointer(&sig[0]))
	}
	if rv := pkcs11.RV(C.p11_verify(ctx, s.handle, pData, C.CK_ULONG(len(data)), pSig, C.CK_ULONG(len(sig)))); rv != pkcs11.OK {
		return rv
	}
	return nil
}

// Encrypt calls C_EncryptInit + C_Encrypt.
func (s *Session) Encrypt(mech pkcs11.Mechanism, key ObjectHandle, data []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return nil, err
	}
	defer C.p11_mech_free(&cMech, kind)

	if rv := pkcs11.RV(C.p11_encrypt_init(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(key))); rv != pkcs11.OK {
		return nil, rv
	}
	var pData *C.CK_BYTE
	if len(data) > 0 {
		pData = (*C.CK_BYTE)(unsafe.Pointer(&data[0]))
	}
	var outLen C.CK_ULONG
	if rv := pkcs11.RV(C.p11_encrypt(ctx, s.handle, pData, C.CK_ULONG(len(data)), nil, &outLen)); rv != pkcs11.OK {
		return nil, rv
	}
	out := make([]byte, int(outLen))
	var pOut *C.CK_BYTE
	if len(out) > 0 {
		pOut = (*C.CK_BYTE)(unsafe.Pointer(&out[0]))
	}
	if rv := pkcs11.RV(C.p11_encrypt(ctx, s.handle, pData, C.CK_ULONG(len(data)), pOut, &outLen)); rv != pkcs11.OK {
		return nil, rv
	}
	return out[:int(outLen)], nil
}

// Decrypt calls C_DecryptInit + C_Decrypt.
func (s *Session) Decrypt(mech pkcs11.Mechanism, key ObjectHandle, data []byte) ([]byte, error) {
	return s.decryptWithContextPIN(mech, key, data, nil)
}

func (s *Session) decryptWithContextPIN(mech pkcs11.Mechanism, key ObjectHandle, data, ctxPIN []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return nil, err
	}
	defer C.p11_mech_free(&cMech, kind)

	if rv := pkcs11.RV(C.p11_decrypt_init(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(key))); rv != pkcs11.OK {
		return nil, rv
	}
	if len(ctxPIN) > 0 {
		p := (*C.CK_UTF8CHAR)(unsafe.Pointer(&ctxPIN[0]))
		if rv := pkcs11.RV(C.p11_login(ctx, s.handle, C.CKU_CONTEXT_SPECIFIC, p, C.CK_ULONG(len(ctxPIN)))); rv != pkcs11.OK {
			return nil, rv
		}
	}

	var pData *C.CK_BYTE
	if len(data) > 0 {
		pData = (*C.CK_BYTE)(unsafe.Pointer(&data[0]))
	}
	var outLen C.CK_ULONG
	if rv := pkcs11.RV(C.p11_decrypt(ctx, s.handle, pData, C.CK_ULONG(len(data)), nil, &outLen)); rv != pkcs11.OK {
		return nil, rv
	}
	out := make([]byte, int(outLen))
	var pOut *C.CK_BYTE
	if len(out) > 0 {
		pOut = (*C.CK_BYTE)(unsafe.Pointer(&out[0]))
	}
	if rv := pkcs11.RV(C.p11_decrypt(ctx, s.handle, pData, C.CK_ULONG(len(data)), pOut, &outLen)); rv != pkcs11.OK {
		return nil, rv
	}
	return out[:int(outLen)], nil
}

// DeriveKey calls C_DeriveKey.
func (s *Session) DeriveKey(mech pkcs11.Mechanism, baseKey ObjectHandle, template ...pkcs11.Attribute) (ObjectHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return 0, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return 0, err
	}
	defer C.p11_mech_free(&cMech, kind)

	cTmpl, n := buildCAttrs(template)
	defer C.p11_attrs_free(cTmpl, n)

	var hDerived C.CK_OBJECT_HANDLE
	if rv := pkcs11.RV(C.p11_derive_key(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(baseKey), cTmpl, C.CK_ULONG(n), &hDerived)); rv != pkcs11.OK {
		return 0, rv
	}
	return ObjectHandle(hDerived), nil
}

// EncapsulateKey calls PKCS#11 v3.2 C_EncapsulateKey.
func (s *Session) EncapsulateKey(mech pkcs11.Mechanism, pubKey ObjectHandle, template ...pkcs11.Attribute) ([]byte, ObjectHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, 0, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return nil, 0, err
	}
	defer C.p11_mech_free(&cMech, kind)

	cTmpl, n := buildCAttrs(template)
	defer C.p11_attrs_free(cTmpl, n)

	var ctLen C.CK_ULONG
	var hKey C.CK_OBJECT_HANDLE
	if rv := pkcs11.RV(C.p11_encapsulate_key(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(pubKey), cTmpl, C.CK_ULONG(n), nil, &ctLen, &hKey)); rv != pkcs11.OK {
		return nil, 0, rv
	}
	ct := make([]byte, int(ctLen))
	var pCT *C.CK_BYTE
	if len(ct) > 0 {
		pCT = (*C.CK_BYTE)(unsafe.Pointer(&ct[0]))
	}
	if rv := pkcs11.RV(C.p11_encapsulate_key(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(pubKey), cTmpl, C.CK_ULONG(n), pCT, &ctLen, &hKey)); rv != pkcs11.OK {
		return nil, 0, rv
	}
	return ct[:int(ctLen)], ObjectHandle(hKey), nil
}

// DecapsulateKey calls PKCS#11 v3.2 C_DecapsulateKey.
func (s *Session) DecapsulateKey(mech pkcs11.Mechanism, privKey ObjectHandle, ciphertext []byte, template ...pkcs11.Attribute) (ObjectHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return 0, err
	}
	cMech, kind, err := buildCMech(mech)
	if err != nil {
		return 0, err
	}
	defer C.p11_mech_free(&cMech, kind)

	cTmpl, n := buildCAttrs(template)
	defer C.p11_attrs_free(cTmpl, n)

	var pCT *C.CK_BYTE
	if len(ciphertext) > 0 {
		pCT = (*C.CK_BYTE)(unsafe.Pointer(&ciphertext[0]))
	}
	var hKey C.CK_OBJECT_HANDLE
	if rv := pkcs11.RV(C.p11_decapsulate_key(ctx, s.handle, &cMech, C.CK_OBJECT_HANDLE(privKey), cTmpl, C.CK_ULONG(n), pCT, C.CK_ULONG(len(ciphertext)), &hKey)); rv != pkcs11.OK {
		return 0, rv
	}
	return ObjectHandle(hKey), nil
}

// GenerateRandom calls C_GenerateRandom.
func (s *Session) GenerateRandom(n int) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, err := s.ctxLocked()
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if rv := pkcs11.RV(C.p11_generate_random(ctx, s.handle, (*C.CK_BYTE)(unsafe.Pointer(&buf[0])), C.CK_ULONG(n))); rv != pkcs11.OK {
		return nil, rv
	}
	return buf, nil
}

func ckString(ptr unsafe.Pointer, n int) string {
	b := C.GoBytes(ptr, C.int(n))
	return strings.TrimRight(string(b), " \x00")
}

func buildCAttrs(attrs []pkcs11.Attribute) (C.CK_ATTRIBUTE_PTR, C.size_t) {
	if len(attrs) == 0 {
		return nil, 0
	}
	n := C.size_t(len(attrs))
	cAttrs := C.p11_attrs_alloc(n)
	for i, a := range attrs {
		var p unsafe.Pointer
		if len(a.Value) > 0 {
			p = unsafe.Pointer(&a.Value[0])
		}
		C.p11_attr_set(cAttrs, C.size_t(i), C.CK_ATTRIBUTE_TYPE(a.Type), p, C.size_t(len(a.Value)))
	}
	return cAttrs, n
}

func buildCMech(m pkcs11.Mechanism) (C.CK_MECHANISM, C.int, error) {
	var cm C.CK_MECHANISM
	typ := C.CK_MECHANISM_TYPE(m.Type)

	switch p := m.Parameter.(type) {
	case nil:
		C.p11_mech_init_empty(&cm, typ)
		return cm, C.P11_MECH_KIND_EMPTY, nil

	case []byte:
		var ptr unsafe.Pointer
		if len(p) > 0 {
			ptr = unsafe.Pointer(&p[0])
		}
		if C.p11_mech_init_raw(&cm, typ, ptr, C.size_t(len(p))) != 0 {
			return cm, C.P11_MECH_KIND_EMPTY, pkcs11.ErrHostMemory
		}
		return cm, C.P11_MECH_KIND_RAW, nil

	case *pkcs11.PSSParams:
		if p == nil {
			C.p11_mech_init_empty(&cm, typ)
			return cm, C.P11_MECH_KIND_EMPTY, nil
		}
		if C.p11_mech_init_pss(&cm, typ, C.CK_MECHANISM_TYPE(p.HashAlg), C.CK_RSA_PKCS_MGF_TYPE(p.MGF), C.CK_ULONG(p.SaltLen)) != 0 {
			return cm, C.P11_MECH_KIND_EMPTY, pkcs11.ErrHostMemory
		}
		return cm, C.P11_MECH_KIND_PSS, nil

	case *pkcs11.OAEPParams:
		if p == nil {
			C.p11_mech_init_empty(&cm, typ)
			return cm, C.P11_MECH_KIND_EMPTY, nil
		}
		var ptr unsafe.Pointer
		if len(p.Label) > 0 {
			ptr = unsafe.Pointer(&p.Label[0])
		}
		if C.p11_mech_init_oaep(&cm, typ, C.CK_MECHANISM_TYPE(p.HashAlg), C.CK_RSA_PKCS_MGF_TYPE(p.MGF), C.CK_RSA_PKCS_OAEP_SOURCE_TYPE(p.Source), ptr, C.size_t(len(p.Label))) != 0 {
			return cm, C.P11_MECH_KIND_EMPTY, pkcs11.ErrHostMemory
		}
		return cm, C.P11_MECH_KIND_OAEP, nil

	case *pkcs11.ECDHParams:
		if p == nil {
			C.p11_mech_init_empty(&cm, typ)
			return cm, C.P11_MECH_KIND_EMPTY, nil
		}
		var pShared, pPub unsafe.Pointer
		if len(p.SharedData) > 0 {
			pShared = unsafe.Pointer(&p.SharedData[0])
		}
		if len(p.PublicData) > 0 {
			pPub = unsafe.Pointer(&p.PublicData[0])
		}
		if C.p11_mech_init_ecdh(&cm, typ, C.CK_EC_KDF_TYPE(p.KDF), pShared, C.size_t(len(p.SharedData)), pPub, C.size_t(len(p.PublicData))) != 0 {
			return cm, C.P11_MECH_KIND_EMPTY, pkcs11.ErrHostMemory
		}
		return cm, C.P11_MECH_KIND_ECDH, nil

	case *pkcs11.SignAdditionalContext:
		if p == nil {
			C.p11_mech_init_empty(&cm, typ)
			return cm, C.P11_MECH_KIND_EMPTY, nil
		}
		var pCtx unsafe.Pointer
		if len(p.Context) > 0 {
			pCtx = unsafe.Pointer(&p.Context[0])
		}
		if C.p11_mech_init_sign_ctx(&cm, typ, C.CK_HEDGE_TYPE(p.HedgeVariant), pCtx, C.size_t(len(p.Context))) != 0 {
			return cm, C.P11_MECH_KIND_EMPTY, pkcs11.ErrHostMemory
		}
		return cm, C.P11_MECH_KIND_SIGN_CTX, nil

	default:
		return cm, C.P11_MECH_KIND_EMPTY, fmt.Errorf("pkcs11/client: unsupported mechanism parameter type %T", m.Parameter)
	}
}
