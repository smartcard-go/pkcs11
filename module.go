package pkcs11

import (
	"crypto/rand"
	"hash"
	"slices"
	"sync"
)

// Module implements the full PKCS#11 v3.2 session, handle, search, and
// cryptographic operation state machine on top of any [Provider].
type Module struct {
	mu          sync.Mutex
	initialized bool
	provider    Provider
	nextHandle  uint64
	sessions    map[uint64]*sessionState
}

type sessionState struct {
	handle         uint64
	slotID         uint64
	rw             bool
	loginRequired  bool
	loggedIn       bool
	userType       UserType
	backend        Session
	handles        map[uint64]*Object
	keyToHandle    map[string]uint64
	sessionObjs    []*Object
	findActive     bool
	findResults    []uint64
	digestOp       hash.Hash
	digestPending  []byte
	signOp         *activeOp
	signPending    []byte
	verifyOp       *activeOp
	encryptMech    *Mechanism
	encryptObj     *Object
	encryptPending []byte
	decryptMech    *Mechanism
	decryptObj     *Object
	decryptPending []byte
}

// NewModule creates an uninitialized PKCS#11 [Module] wrapping provider.
func NewModule(provider Provider) *Module {
	return &Module{
		provider:   provider,
		nextHandle: 1,
		sessions:   make(map[uint64]*sessionState),
	}
}

func (m *Module) allocHandleLocked() uint64 {
	h := m.nextHandle
	m.nextHandle++
	return h
}

// Initialize implements C_Initialize.
func (m *Module) Initialize() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.initialized {
		return ErrCryptokiAlreadyInitialized
	}
	if m.provider == nil {
		return ErrGeneralError
	}
	m.initialized = true
	return nil
}

// Finalize implements C_Finalize.
func (m *Module) Finalize() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return ErrCryptokiNotInitialized
	}
	for _, st := range m.sessions {
		_ = st.backend.Close()
	}
	m.sessions = make(map[uint64]*sessionState)
	if fin, ok := m.provider.(Finalizer); ok {
		_ = fin.Finalize()
	}
	m.initialized = false
	return nil
}

// GetInfo implements C_GetInfo.
func (m *Module) GetInfo() (LibraryInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return LibraryInfo{}, ErrCryptokiNotInitialized
	}
	return m.provider.Info(), nil
}

func (m *Module) findSlotLocked(slotID uint64) (Slot, error) {
	slots, err := m.provider.Slots(false)
	if err != nil {
		return nil, RVOf(err)
	}
	for _, s := range slots {
		if s.ID() == slotID {
			return s, nil
		}
	}
	return nil, ErrSlotIDInvalid
}

// GetSlotList implements C_GetSlotList.
func (m *Module) GetSlotList(tokenPresent bool) ([]uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return nil, ErrCryptokiNotInitialized
	}
	slots, err := m.provider.Slots(tokenPresent)
	if err != nil {
		return nil, RVOf(err)
	}
	ids := make([]uint64, len(slots))
	for i, s := range slots {
		ids[i] = s.ID()
	}
	return ids, nil
}

// GetSlotInfo implements C_GetSlotInfo.
func (m *Module) GetSlotInfo(slotID uint64) (SlotInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return SlotInfo{}, ErrCryptokiNotInitialized
	}
	s, err := m.findSlotLocked(slotID)
	if err != nil {
		return SlotInfo{}, err
	}
	return s.Info(), nil
}

// GetTokenInfo implements C_GetTokenInfo.
func (m *Module) GetTokenInfo(slotID uint64) (TokenInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return TokenInfo{}, ErrCryptokiNotInitialized
	}
	s, err := m.findSlotLocked(slotID)
	if err != nil {
		return TokenInfo{}, err
	}
	tok, err := s.Token()
	if err != nil {
		return TokenInfo{}, RVOf(err)
	}
	info := tok.Info()
	var total, rwTotal uint64
	for _, st := range m.sessions {
		if st.slotID == slotID {
			total++
			if st.rw {
				rwTotal++
			}
		}
	}
	if info.SessionCount == 0 {
		info.SessionCount = total
	}
	if info.RWSessionCount == 0 {
		info.RWSessionCount = rwTotal
	}
	return info, nil
}

func (m *Module) mechanismsLocked(slotID uint64) ([]MechanismInfo, error) {
	s, err := m.findSlotLocked(slotID)
	if err != nil {
		return nil, err
	}
	tok, err := s.Token()
	if err != nil {
		return nil, RVOf(err)
	}
	if ml, ok := tok.(MechanismLister); ok {
		return ml.Mechanisms(), nil
	}
	return DefaultMechanisms(), nil
}

// GetMechanismList implements C_GetMechanismList.
func (m *Module) GetMechanismList(slotID uint64) ([]MechanismType, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return nil, ErrCryptokiNotInitialized
	}
	mechs, err := m.mechanismsLocked(slotID)
	if err != nil {
		return nil, err
	}
	out := make([]MechanismType, len(mechs))
	for i, mi := range mechs {
		out[i] = mi.Type
	}
	return out, nil
}

// GetMechanismInfo implements C_GetMechanismInfo.
func (m *Module) GetMechanismInfo(slotID uint64, typ MechanismType) (MechanismInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return MechanismInfo{}, ErrCryptokiNotInitialized
	}
	mechs, err := m.mechanismsLocked(slotID)
	if err != nil {
		return MechanismInfo{}, err
	}
	for _, mi := range mechs {
		if mi.Type == typ {
			return mi, nil
		}
	}
	return MechanismInfo{}, ErrMechanismInvalid
}

// OpenSession implements C_OpenSession.
func (m *Module) OpenSession(slotID uint64, flags SessionFlags) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return 0, ErrCryptokiNotInitialized
	}
	if flags&SessionSerialSession == 0 {
		return 0, ErrSessionParallelNotSupport
	}
	s, err := m.findSlotLocked(slotID)
	if err != nil {
		return 0, err
	}
	tok, err := s.Token()
	if err != nil {
		return 0, RVOf(err)
	}
	rw := flags&SessionRWSession != 0
	sess, err := tok.OpenSession(rw)
	if err != nil {
		return 0, RVOf(err)
	}
	h := m.allocHandleLocked()
	m.sessions[h] = &sessionState{
		handle:        h,
		slotID:        slotID,
		rw:            rw,
		loginRequired: tok.Info().Flags&TokenLoginRequired != 0,
		backend:       sess,
		handles:       make(map[uint64]*Object),
		keyToHandle:   make(map[string]uint64),
	}
	return h, nil
}

// CloseSession implements C_CloseSession.
func (m *Module) CloseSession(hSession uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return ErrCryptokiNotInitialized
	}
	st, ok := m.sessions[hSession]
	if !ok {
		return ErrSessionHandleInvalid
	}
	delete(m.sessions, hSession)
	return st.backend.Close()
}

// CloseAllSessions implements C_CloseAllSessions.
func (m *Module) CloseAllSessions(slotID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return ErrCryptokiNotInitialized
	}
	if _, err := m.findSlotLocked(slotID); err != nil {
		return err
	}
	for h, st := range m.sessions {
		if st.slotID == slotID {
			_ = st.backend.Close()
			delete(m.sessions, h)
		}
	}
	return nil
}

func (m *Module) sessionLocked(hSession uint64) (*sessionState, error) {
	if !m.initialized {
		return nil, ErrCryptokiNotInitialized
	}
	st, ok := m.sessions[hSession]
	if !ok {
		return nil, ErrSessionHandleInvalid
	}
	return st, nil
}

// GetSessionInfo implements C_GetSessionInfo.
func (m *Module) GetSessionInfo(hSession uint64) (SessionInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return SessionInfo{}, err
	}
	flags := SessionSerialSession
	state := StateROPublicSession
	if st.rw {
		flags |= SessionRWSession
		state = StateRWPublicSession
	}
	if st.loggedIn {
		switch {
		case st.userType == UserSO:
			state = StateRWSOFunctions
		case st.rw:
			state = StateRWUserFunctions
		default:
			state = StateROUserFunctions
		}
	}
	return SessionInfo{SlotID: st.slotID, State: state, Flags: flags}, nil
}

// Login implements C_Login.
func (m *Module) Login(hSession uint64, user UserType, pin []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if user == UserSO && !st.rw {
		return ErrSessionReadOnlyExists
	}
	if auth, ok := st.backend.(Authenticator); ok {
		if err := auth.Login(user, pin); err != nil {
			return RVOf(err)
		}
	}
	st.loggedIn = true
	st.userType = user
	return nil
}

// Logout implements C_Logout.
func (m *Module) Logout(hSession uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if !st.loggedIn {
		return ErrUserNotLoggedIn
	}
	if auth, ok := st.backend.(Authenticator); ok {
		if err := auth.Logout(); err != nil {
			return RVOf(err)
		}
	}
	st.loggedIn = false
	return nil
}

// InitPIN implements C_InitPIN.
func (m *Module) InitPIN(hSession uint64, pin []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if !st.rw {
		return ErrSessionReadOnly
	}
	pm, ok := st.backend.(PINManager)
	if !ok {
		return ErrFunctionNotSupported
	}
	return pm.InitPIN(pin)
}

// SetPIN implements C_SetPIN.
func (m *Module) SetPIN(hSession uint64, oldPIN, newPIN []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if !st.rw {
		return ErrSessionReadOnly
	}
	pm, ok := st.backend.(PINManager)
	if !ok {
		return ErrFunctionNotSupported
	}
	return pm.SetPIN(oldPIN, newPIN)
}

func (m *Module) registerObjectLocked(st *sessionState, obj *Object) uint64 {
	if obj.UniqueKey != "" {
		if h, ok := st.keyToHandle[obj.UniqueKey]; ok {
			st.handles[h] = obj
			return h
		}
		h := m.allocHandleLocked()
		st.keyToHandle[obj.UniqueKey] = h
		st.handles[h] = obj
		return h
	}
	h := m.allocHandleLocked()
	st.handles[h] = obj
	return h
}

func objectIsPrivate(obj *Object) bool {
	v, ok := obj.EffectiveAttr(AttrPrivate)
	return ok && len(v) == 1 && v[0] != 0
}

func (m *Module) refreshObjectsLocked(st *sessionState) ([]uint64, error) {
	objs, err := st.backend.Objects()
	if err != nil {
		return nil, RVOf(err)
	}
	handles := make([]uint64, 0, len(objs)+len(st.sessionObjs))
	for i := range objs {
		obj := objs[i]
		if st.loginRequired && !st.loggedIn && objectIsPrivate(&obj) {
			continue
		}
		handles = append(handles, m.registerObjectLocked(st, &obj))
	}
	for _, so := range st.sessionObjs {
		if st.loginRequired && !st.loggedIn && objectIsPrivate(so) {
			continue
		}
		handles = append(handles, m.registerObjectLocked(st, so))
	}
	return handles, nil
}

// FindObjectsInit implements C_FindObjectsInit.
func (m *Module) FindObjectsInit(hSession uint64, template []Attribute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if st.findActive {
		return ErrOperationActive
	}
	all, err := m.refreshObjectsLocked(st)
	if err != nil {
		return err
	}
	var matched []uint64
	for _, h := range all {
		if st.handles[h].Match(template) {
			matched = append(matched, h)
		}
	}
	st.findActive = true
	st.findResults = matched
	return nil
}

// FindObjects implements C_FindObjects.
func (m *Module) FindObjects(hSession uint64, maxCount int) ([]uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, err
	}
	if !st.findActive {
		return nil, ErrOperationNotInitialized
	}
	if maxCount <= 0 || len(st.findResults) == 0 {
		return nil, nil
	}
	n := min(maxCount, len(st.findResults))
	out := slices.Clone(st.findResults[:n])
	st.findResults = st.findResults[n:]
	return out, nil
}

// FindObjectsFinal implements C_FindObjectsFinal.
func (m *Module) FindObjectsFinal(hSession uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if !st.findActive {
		return ErrOperationNotInitialized
	}
	st.findActive = false
	st.findResults = nil
	return nil
}

// AttrResult represents one queried attribute in GetAttributeValue.
type AttrResult struct {
	Type        AttributeType
	Value       []byte
	Unavailable bool
}

// GetAttributeValue implements C_GetAttributeValue, returning per-attribute
// values and any aggregate status (ErrAttributeSensitive or ErrAttributeTypeInvalid)
// while still populating all valid attributes per the PKCS#11 specification.
//
// Lookup checks (1) SensitiveAttributes, (2) explicit Object attributes,
// (3) optional Session AttributeResolver override, and (4) OASIS PKCS#11 v3.2
// class defaults from [Object.DefaultAttr].
func (m *Module) GetAttributeValue(hSession, hObject uint64, types []AttributeType) ([]AttrResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, err
	}
	obj, ok := st.handles[hObject]
	if !ok {
		return nil, ErrObjectHandleInvalid
	}
	resolver, hasResolver := st.backend.(AttributeResolver)
	res := make([]AttrResult, len(types))
	var retErr error
	for i, t := range types {
		res[i].Type = t
		if obj.SensitiveAttributes[t] {
			res[i].Unavailable = true
			if retErr == nil {
				retErr = ErrAttributeSensitive
			}
			continue
		}
		if val, found := obj.Attr(t); found {
			res[i].Value = val
			continue
		}
		if hasResolver {
			val, found, rerr := resolver.GetAttribute(*obj, t)
			if rerr != nil {
				res[i].Unavailable = true
				if retErr == nil {
					retErr = RVOf(rerr)
				}
				continue
			}
			if found {
				res[i].Value = val
				continue
			}
		}
		if val, found := obj.DefaultAttr(t); found {
			res[i].Value = val
			continue
		}
		res[i].Unavailable = true
		if retErr == nil {
			retErr = ErrAttributeTypeInvalid
		}
	}
	return res, retErr
}

// CreateObject implements C_CreateObject.
func (m *Module) CreateObject(hSession uint64, template []Attribute) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, err
	}
	if om, ok := st.backend.(ObjectManager); ok {
		obj, err := om.CreateObject(template)
		if err != nil {
			return 0, RVOf(err)
		}
		return m.registerObjectLocked(st, &obj), nil
	}
	// Session-only fallback for non-token objects.
	for _, a := range template {
		if a.Type == AttrToken && len(a.Value) == 1 && a.Value[0] != 0 {
			return 0, ErrFunctionNotSupported
		}
	}
	obj := NewRawObject(template...)
	for _, defTrue := range []AttributeType{AttrModifiable, AttrCopyable, AttrDestroyable} {
		if _, set := obj.Attr(defTrue); !set {
			obj.SetAttr(AttrBool(defTrue, true))
		}
	}
	st.sessionObjs = append(st.sessionObjs, &obj)
	return m.registerObjectLocked(st, &obj), nil
}

// DestroyObject implements C_DestroyObject.
func (m *Module) DestroyObject(hSession, hObject uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	obj, ok := st.handles[hObject]
	if !ok {
		return ErrObjectHandleInvalid
	}
	// Check if it is a session-only object first.
	for i, so := range st.sessionObjs {
		if so == obj {
			st.sessionObjs = slices.Delete(st.sessionObjs, i, i+1)
			delete(st.handles, hObject)
			return nil
		}
	}
	om, ok := st.backend.(ObjectManager)
	if !ok {
		return ErrFunctionNotSupported
	}
	if err := om.DestroyObject(*obj); err != nil {
		return RVOf(err)
	}
	delete(st.handles, hObject)
	if obj.UniqueKey != "" {
		delete(st.keyToHandle, obj.UniqueKey)
	}
	return nil
}

// SetAttributeValue implements C_SetAttributeValue, updating mutable session
// objects in-memory and delegating token objects to [AttributeSetter] if implemented.
func (m *Module) SetAttributeValue(hSession, hObject uint64, template []Attribute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	obj, ok := st.handles[hObject]
	if !ok {
		return ErrObjectHandleInvalid
	}
	for _, a := range template {
		switch a.Type {
		case AttrClass, AttrKeyType, AttrToken:
			return ErrAttributeReadOnly
		}
	}
	if slices.Contains(st.sessionObjs, obj) {
		v, ok := obj.EffectiveAttr(AttrModifiable)
		if !ok || len(v) != 1 || v[0] == 0 {
			return ErrAttributeReadOnly
		}
		for _, a := range template {
			obj.SetAttr(AttrBytes(a.Type, a.Value))
		}
		return nil
	}
	if !st.rw {
		return ErrSessionReadOnly
	}
	as, ok := st.backend.(AttributeSetter)
	if !ok {
		return ErrAttributeReadOnly
	}
	if err := as.SetAttributeValue(*obj, template); err != nil {
		return RVOf(err)
	}
	for _, a := range template {
		obj.SetAttr(AttrBytes(a.Type, a.Value))
	}
	return nil
}

// GetObjectSize implements C_GetObjectSize, delegating to [ObjectSizer] or
// summing stored attribute byte lengths by default.
func (m *Module) GetObjectSize(hSession, hObject uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, err
	}
	obj, ok := st.handles[hObject]
	if !ok {
		return 0, ErrObjectHandleInvalid
	}
	if osizer, ok := st.backend.(ObjectSizer); ok {
		sz, err := osizer.GetObjectSize(*obj)
		if err != nil {
			return 0, RVOf(err)
		}
		return sz, nil
	}
	var total uint64
	for _, a := range obj.Attributes {
		total += uint64(len(a.Value))
	}
	return total, nil
}

// CopyObject implements C_CopyObject, delegating to [ObjectCopier] or copying
// copyable objects into session storage by default.
func (m *Module) CopyObject(hSession, hObject uint64, template []Attribute) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, err
	}
	obj, ok := st.handles[hObject]
	if !ok {
		return 0, ErrObjectHandleInvalid
	}
	if oc, ok := st.backend.(ObjectCopier); ok {
		cp, err := oc.CopyObject(*obj, template)
		if err != nil {
			return 0, RVOf(err)
		}
		return m.registerObjectLocked(st, &cp), nil
	}
	if v, ok := obj.EffectiveAttr(AttrCopyable); !ok || len(v) != 1 || v[0] == 0 {
		return 0, ErrActionProhibited
	}
	for _, a := range template {
		if a.Type == AttrToken && len(a.Value) == 1 && a.Value[0] != 0 {
			return 0, ErrFunctionNotSupported
		}
	}
	copied := Object{
		Attributes:    make([]Attribute, len(obj.Attributes)),
		PublicKey:     obj.PublicKey,
		Signer:        obj.Signer,
		Decrypter:     obj.Decrypter,
		ECDH:          obj.ECDH,
		Decapsulator:  obj.Decapsulator,
		MLKEMEncapKey: slices.Clone(obj.MLKEMEncapKey),
		MLKEMParamSet: obj.MLKEMParamSet,
		MLDSAPubKey:   slices.Clone(obj.MLDSAPubKey),
		MLDSAParamSet: obj.MLDSAParamSet,
	}
	for i, a := range obj.Attributes {
		copied.Attributes[i] = AttrBytes(a.Type, a.Value)
	}
	if len(obj.SensitiveAttributes) > 0 {
		copied.SensitiveAttributes = make(map[AttributeType]bool, len(obj.SensitiveAttributes))
		for k, v := range obj.SensitiveAttributes {
			copied.SensitiveAttributes[k] = v
		}
	}
	for _, a := range template {
		copied.SetAttr(AttrBytes(a.Type, a.Value))
	}
	copied.SetAttr(AttrBool(AttrToken, false))
	st.sessionObjs = append(st.sessionObjs, &copied)
	return m.registerObjectLocked(st, &copied), nil
}

// InitToken implements C_InitToken, delegating to [TokenInitializer] if implemented.
func (m *Module) InitToken(slotID uint64, soPIN []byte, label string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return ErrCryptokiNotInitialized
	}
	s, err := m.findSlotLocked(slotID)
	if err != nil {
		return err
	}
	for _, st := range m.sessions {
		if st.slotID == slotID {
			return ErrSessionExists
		}
	}
	ti, ok := s.(TokenInitializer)
	if !ok {
		return ErrFunctionNotSupported
	}
	if err := ti.InitToken(soPIN, label); err != nil {
		return RVOf(err)
	}
	return nil
}

// WaitForSlotEvent implements C_WaitForSlotEvent, delegating to [SlotEventWaiter]
// if implemented, or returning [ErrNoEvent] on non-blocking polls and
// [ErrFunctionNotSupported] on blocking calls.
func (m *Module) WaitForSlotEvent(flags uint64) (uint64, error) {
	m.mu.Lock()
	if !m.initialized {
		m.mu.Unlock()
		return 0, ErrCryptokiNotInitialized
	}
	prov := m.provider
	m.mu.Unlock()

	dontBlock := flags&WaitDontBlock != 0
	if w, ok := prov.(SlotEventWaiter); ok {
		id, err := w.WaitForSlotEvent(dontBlock)
		if err != nil {
			return 0, RVOf(err)
		}
		return id, nil
	}
	if dontBlock {
		return 0, ErrNoEvent
	}
	return 0, ErrFunctionNotSupported
}

// deliverOutput implements PKCS#11 §5.2 two-pass output buffer sizing.
// When maxLen < 0 (C caller passed NULL output buffer), out is cached in
// *pending and (nil, len(out), nil) is returned while keeping the operation active.
// When maxLen < len(out), out is cached in *pending and (nil, len(out), ErrBufferTooSmall)
// is returned while keeping the operation active.
// Otherwise, *pending is cleared, finish() terminates the operation, and out is returned.
func deliverOutput(out []byte, maxLen int, pending *[]byte, finish func()) ([]byte, int, error) {
	if maxLen < 0 {
		*pending = out
		return nil, len(out), nil
	}
	if maxLen < len(out) {
		*pending = out
		return nil, len(out), ErrBufferTooSmall
	}
	*pending = nil
	finish()
	return out, len(out), nil
}

// DigestInit implements C_DigestInit.
func (m *Module) DigestInit(hSession uint64, mech Mechanism) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	h, ok := hashForMechanism(mech.Type)
	if !ok {
		return ErrMechanismInvalid
	}
	hh, err := newHash(h)
	if err != nil {
		return err
	}
	st.digestOp = hh
	st.digestPending = nil
	return nil
}

// Digest implements C_Digest.
func (m *Module) Digest(hSession uint64, data []byte) ([]byte, error) {
	out, _, err := m.DigestBuf(hSession, data, 1<<30)
	return out, err
}

// DigestBuf implements C_Digest with PKCS#11 two-pass output buffer sizing.
// Pass maxLen < 0 when the caller passed a NULL output buffer.
func (m *Module) DigestBuf(hSession uint64, data []byte, maxLen int) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	if st.digestPending != nil {
		return deliverOutput(st.digestPending, maxLen, &st.digestPending, func() { st.digestOp = nil })
	}
	if st.digestOp == nil {
		return nil, 0, ErrOperationNotInitialized
	}
	st.digestOp.Write(data)
	sum := st.digestOp.Sum(nil)
	return deliverOutput(sum, maxLen, &st.digestPending, func() { st.digestOp = nil })
}

// DigestUpdate implements C_DigestUpdate.
func (m *Module) DigestUpdate(hSession uint64, part []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if st.digestOp == nil {
		return ErrOperationNotInitialized
	}
	st.digestOp.Write(part)
	return nil
}

// DigestFinal implements C_DigestFinal.
func (m *Module) DigestFinal(hSession uint64) ([]byte, error) {
	out, _, err := m.DigestFinalBuf(hSession, 1<<30)
	return out, err
}

// DigestFinalBuf implements C_DigestFinal with PKCS#11 two-pass output buffer sizing.
func (m *Module) DigestFinalBuf(hSession uint64, maxLen int) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	if st.digestPending != nil {
		return deliverOutput(st.digestPending, maxLen, &st.digestPending, func() { st.digestOp = nil })
	}
	if st.digestOp == nil {
		return nil, 0, ErrOperationNotInitialized
	}
	sum := st.digestOp.Sum(nil)
	return deliverOutput(sum, maxLen, &st.digestPending, func() { st.digestOp = nil })
}

// SignInit implements C_SignInit.
func (m *Module) SignInit(hSession uint64, mech Mechanism, hKey uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	obj, ok := st.handles[hKey]
	if !ok {
		return ErrKeyHandleInvalid
	}
	op, err := initSignOp(mech, obj)
	if err != nil {
		return err
	}
	st.signOp = op
	st.signPending = nil
	return nil
}

// Sign implements C_Sign.
func (m *Module) Sign(hSession uint64, data []byte) ([]byte, error) {
	out, _, err := m.SignBuf(hSession, data, 1<<30)
	return out, err
}

// SignBuf implements C_Sign with PKCS#11 two-pass output buffer sizing.
func (m *Module) SignBuf(hSession uint64, data []byte, maxLen int) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	if st.signPending != nil {
		return deliverOutput(st.signPending, maxLen, &st.signPending, func() { st.signOp = nil })
	}
	if st.signOp == nil {
		return nil, 0, ErrOperationNotInitialized
	}
	st.signOp.update(data)
	sig, err := st.signOp.finishSign()
	if err != nil {
		st.signOp = nil
		return nil, 0, err
	}
	return deliverOutput(sig, maxLen, &st.signPending, func() { st.signOp = nil })
}

// SignUpdate implements C_SignUpdate.
func (m *Module) SignUpdate(hSession uint64, part []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if st.signOp == nil {
		return ErrOperationNotInitialized
	}
	st.signOp.update(part)
	return nil
}

// SignFinal implements C_SignFinal.
func (m *Module) SignFinal(hSession uint64) ([]byte, error) {
	out, _, err := m.SignFinalBuf(hSession, 1<<30)
	return out, err
}

// SignFinalBuf implements C_SignFinal with PKCS#11 two-pass output buffer sizing.
func (m *Module) SignFinalBuf(hSession uint64, maxLen int) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	if st.signPending != nil {
		return deliverOutput(st.signPending, maxLen, &st.signPending, func() { st.signOp = nil })
	}
	if st.signOp == nil {
		return nil, 0, ErrOperationNotInitialized
	}
	sig, err := st.signOp.finishSign()
	if err != nil {
		st.signOp = nil
		return nil, 0, err
	}
	return deliverOutput(sig, maxLen, &st.signPending, func() { st.signOp = nil })
}

// VerifyInit implements C_VerifyInit.
func (m *Module) VerifyInit(hSession uint64, mech Mechanism, hKey uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	obj, ok := st.handles[hKey]
	if !ok {
		return ErrKeyHandleInvalid
	}
	op, err := initVerifyOp(mech, obj)
	if err != nil {
		return err
	}
	st.verifyOp = op
	return nil
}

// Verify implements C_Verify.
func (m *Module) Verify(hSession uint64, data, sig []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if st.verifyOp == nil {
		return ErrOperationNotInitialized
	}
	op := st.verifyOp
	st.verifyOp = nil
	op.update(data)
	return op.finishVerify(sig)
}

// VerifyUpdate implements C_VerifyUpdate.
func (m *Module) VerifyUpdate(hSession uint64, part []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if st.verifyOp == nil {
		return ErrOperationNotInitialized
	}
	st.verifyOp.update(part)
	return nil
}

// VerifyFinal implements C_VerifyFinal.
func (m *Module) VerifyFinal(hSession uint64, sig []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if st.verifyOp == nil {
		return ErrOperationNotInitialized
	}
	op := st.verifyOp
	st.verifyOp = nil
	return op.finishVerify(sig)
}

// EncryptInit implements C_EncryptInit.
func (m *Module) EncryptInit(hSession uint64, mech Mechanism, hKey uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	obj, ok := st.handles[hKey]
	if !ok {
		return ErrKeyHandleInvalid
	}
	st.encryptMech = &mech
	st.encryptObj = obj
	st.encryptPending = nil
	return nil
}

// Encrypt implements C_Encrypt.
func (m *Module) Encrypt(hSession uint64, plaintext []byte) ([]byte, error) {
	out, _, err := m.EncryptBuf(hSession, plaintext, 1<<30)
	return out, err
}

// EncryptBuf implements C_Encrypt with PKCS#11 two-pass output buffer sizing.
func (m *Module) EncryptBuf(hSession uint64, plaintext []byte, maxLen int) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	if st.encryptPending != nil {
		return deliverOutput(st.encryptPending, maxLen, &st.encryptPending, func() { st.encryptMech, st.encryptObj = nil, nil })
	}
	if st.encryptMech == nil || st.encryptObj == nil {
		return nil, 0, ErrOperationNotInitialized
	}
	ct, err := encryptWithObject(*st.encryptMech, st.encryptObj, plaintext)
	if err != nil {
		st.encryptMech, st.encryptObj = nil, nil
		return nil, 0, err
	}
	return deliverOutput(ct, maxLen, &st.encryptPending, func() { st.encryptMech, st.encryptObj = nil, nil })
}

// DecryptInit implements C_DecryptInit.
func (m *Module) DecryptInit(hSession uint64, mech Mechanism, hKey uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	obj, ok := st.handles[hKey]
	if !ok {
		return ErrKeyHandleInvalid
	}
	st.decryptMech = &mech
	st.decryptObj = obj
	st.decryptPending = nil
	return nil
}

// Decrypt implements C_Decrypt.
func (m *Module) Decrypt(hSession uint64, ciphertext []byte) ([]byte, error) {
	out, _, err := m.DecryptBuf(hSession, ciphertext, 1<<30)
	return out, err
}

// DecryptBuf implements C_Decrypt with PKCS#11 two-pass output buffer sizing.
func (m *Module) DecryptBuf(hSession uint64, ciphertext []byte, maxLen int) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	if st.decryptPending != nil {
		return deliverOutput(st.decryptPending, maxLen, &st.decryptPending, func() { st.decryptMech, st.decryptObj = nil, nil })
	}
	if st.decryptMech == nil || st.decryptObj == nil {
		return nil, 0, ErrOperationNotInitialized
	}
	pt, err := decryptWithObject(*st.decryptMech, st.decryptObj, ciphertext)
	if err != nil {
		st.decryptMech, st.decryptObj = nil, nil
		return nil, 0, err
	}
	return deliverOutput(pt, maxLen, &st.decryptPending, func() { st.decryptMech, st.decryptObj = nil, nil })
}

// GenerateKeyPair implements C_GenerateKeyPair.
func (m *Module) GenerateKeyPair(hSession uint64, mech Mechanism, pubTemplate, privTemplate []Attribute) (hPub, hPriv uint64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, 0, err
	}
	kg, ok := st.backend.(KeyGenerator)
	if !ok {
		return 0, 0, ErrFunctionNotSupported
	}
	pub, priv, err := kg.GenerateKeyPair(mech, pubTemplate, privTemplate)
	if err != nil {
		return 0, 0, RVOf(err)
	}
	return m.registerObjectLocked(st, &pub), m.registerObjectLocked(st, &priv), nil
}

// DeriveKey implements C_DeriveKey (CKM_ECDH1_DERIVE).
func (m *Module) DeriveKey(hSession uint64, mech Mechanism, hBaseKey uint64, template []Attribute) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, err
	}
	obj, ok := st.handles[hBaseKey]
	if !ok {
		return 0, ErrKeyHandleInvalid
	}
	shared, err := deriveECDH(mech, obj)
	if err != nil {
		return 0, err
	}
	sec := NewSecretKeyObject(KeyGenericSecret, shared, template)
	st.sessionObjs = append(st.sessionObjs, &sec)
	return m.registerObjectLocked(st, &sec), nil
}

// EncapsulateKeySize returns the expected ciphertext length for C_EncapsulateKey
// without creating a session secret key, supporting two-pass buffer sizing.
func (m *Module) EncapsulateKeySize(hSession uint64, mech Mechanism, hPublicKey uint64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, err
	}
	obj, ok := st.handles[hPublicKey]
	if !ok {
		return 0, ErrKeyHandleInvalid
	}
	return mlkemCiphertextSize(mech, obj)
}

// EncapsulateKey implements PKCS#11 v3.2 C_EncapsulateKey (CKM_ML_KEM).
func (m *Module) EncapsulateKey(hSession uint64, mech Mechanism, hPublicKey uint64, template []Attribute) (ciphertext []byte, hKey uint64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return nil, 0, err
	}
	obj, ok := st.handles[hPublicKey]
	if !ok {
		return nil, 0, ErrKeyHandleInvalid
	}
	ct, ss, err := encapsulateMLKEM(mech, obj)
	if err != nil {
		return nil, 0, err
	}
	sec := NewSecretKeyObject(KeyGenericSecret, ss, template)
	st.sessionObjs = append(st.sessionObjs, &sec)
	return ct, m.registerObjectLocked(st, &sec), nil
}

// DecapsulateKey implements PKCS#11 v3.2 C_DecapsulateKey (CKM_ML_KEM).
func (m *Module) DecapsulateKey(hSession uint64, mech Mechanism, hPrivateKey uint64, template []Attribute, ciphertext []byte) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return 0, err
	}
	obj, ok := st.handles[hPrivateKey]
	if !ok {
		return 0, ErrKeyHandleInvalid
	}
	ss, err := decapsulateMLKEM(mech, obj, ciphertext)
	if err != nil {
		return 0, err
	}
	sec := NewSecretKeyObject(KeyGenericSecret, ss, template)
	st.sessionObjs = append(st.sessionObjs, &sec)
	return m.registerObjectLocked(st, &sec), nil
}

// SessionCancel implements PKCS#11 v3.0+ C_SessionCancel.
func (m *Module) SessionCancel(hSession uint64, flags uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if flags == 0 || flags&uint64(MechFlagDigest) != 0 {
		st.digestOp = nil
		st.digestPending = nil
	}
	if flags == 0 || flags&uint64(MechFlagSign) != 0 {
		st.signOp = nil
		st.signPending = nil
	}
	if flags == 0 || flags&uint64(MechFlagVerify) != 0 {
		st.verifyOp = nil
	}
	if flags == 0 || flags&uint64(MechFlagEncrypt) != 0 {
		st.encryptMech, st.encryptObj, st.encryptPending = nil, nil, nil
	}
	if flags == 0 || flags&uint64(MechFlagDecrypt) != 0 {
		st.decryptMech, st.decryptObj, st.decryptPending = nil, nil, nil
	}
	return nil
}

// GenerateRandom implements C_GenerateRandom.
func (m *Module) GenerateRandom(hSession uint64, dst []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if rs, ok := st.backend.(RandomSource); ok {
		return rs.GenerateRandom(dst)
	}
	_, err = rand.Read(dst)
	return err
}

// SeedRandom implements C_SeedRandom.
func (m *Module) SeedRandom(hSession uint64, seed []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := m.sessionLocked(hSession)
	if err != nil {
		return err
	}
	if rs, ok := st.backend.(RandomSource); ok {
		return rs.SeedRandom(seed)
	}
	return nil
}
