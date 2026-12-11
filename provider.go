package pkcs11

import (
	"crypto"
	"crypto/ecdh"
)

// Provider is the top-level backend interface implemented by a PKCS#11 module.
// Register a Provider with [Register] so [github.com/smartcard-go/pkcs11/cabi]
// serves it as a loadable PKCS#11 v3.2 C shared library.
//
// Providers can embed [BaseProvider] for default metadata and Finalize behavior,
// and optionally implement [Finalizer] or [SlotEventWaiter].
type Provider interface {
	// Info returns library metadata reported by C_GetInfo.
	Info() LibraryInfo
	// Slots returns the currently available slots. When tokenPresent is true,
	// slots without a token should be omitted.
	Slots(tokenPresent bool) ([]Slot, error)
}

// Finalizer is an optional interface a [Provider] may implement to release
// hardware resources when C_Finalize is called.
type Finalizer interface {
	Finalize() error
}

// SlotEventWaiter is an optional interface a [Provider] may implement to
// override C_WaitForSlotEvent. When unimplemented, C_WaitForSlotEvent with
// CKF_DONT_BLOCK returns [ErrNoEvent] and blocking waits return
// [ErrFunctionNotSupported].
type SlotEventWaiter interface {
	WaitForSlotEvent(dontBlock bool) (slotID uint64, err error)
}

// Slot represents a PKCS#11 slot (such as a smartcard reader or virtual HSM slot).
// Embed [BaseSlot] to inherit sensible [SlotInfo] defaults.
type Slot interface {
	// ID returns the stable non-zero or zero-based slot identifier.
	ID() uint64
	// Info returns slot metadata reported by C_GetSlotInfo.
	Info() SlotInfo
	// Token returns the token currently present in the slot, or [ErrTokenNotPresent].
	Token() (Token, error)
}

// TokenInitializer is an optional [Slot] interface for C_InitToken. When
// unimplemented, C_InitToken returns [ErrFunctionNotSupported].
type TokenInitializer interface {
	InitToken(soPIN []byte, label string) error
}

// Token represents a cryptographic token (such as a smartcard or software vault).
// Embed [BaseToken] to inherit default [TokenInfo] and mechanism listing.
type Token interface {
	// Info returns token metadata reported by C_GetTokenInfo.
	Info() TokenInfo
	// OpenSession opens a new session on the token. rw is true for C_OpenSession
	// with CKF_RW_SESSION.
	OpenSession(rw bool) (Session, error)
}

// MechanismLister is an optional [Token] interface to override the default
// mechanism list synthesized by the framework.
type MechanismLister interface {
	Mechanisms() []MechanismInfo
}

// Session represents an open PKCS#11 session on a [Token].
//
// Backends return standard [Object] values synthesized via [NewCertificateObject],
// [NewKeyPairObjects], [NewMLKEMKeyPairObjects], [NewMLDSAKeyPairObjects], or
// [NewRawObject]. Implement any of the optional extension interfaces
// ([Authenticator], [PINManager], [KeyGenerator], [ObjectManager],
// [RandomSource], [AttributeResolver], [AttributeSetter], [ObjectSizer],
// [ObjectCopier]) to override SDK defaults. Embed [BaseSession] for defaults.
type Session interface {
	// Close releases any per-session state.
	Close() error
	// Objects returns the objects visible in this session. Note that when
	// [TokenLoginRequired] is set in [TokenInfo.Flags], [Module] automatically
	// hides objects with CKA_PRIVATE=true until C_Login succeeds.
	Objects() ([]Object, error)
}

// AttributeResolver is an optional [Session] interface to dynamically supply
// or override individual object attributes in C_GetAttributeValue before
// falling back to the SDK's PKCS#11 v3.2 class defaults.
type AttributeResolver interface {
	GetAttribute(obj Object, typ AttributeType) (val []byte, ok bool, err error)
}

// AttributeSetter is an optional [Session] interface to handle C_SetAttributeValue
// on token objects. When unimplemented, token objects return
// [ErrAttributeReadOnly] while mutable session objects are updated by [Module].
type AttributeSetter interface {
	SetAttributeValue(obj Object, template []Attribute) error
}

// ObjectSizer is an optional [Session] interface to override C_GetObjectSize.
// When unimplemented, [Module] sums the object's stored attribute value lengths.
type ObjectSizer interface {
	GetObjectSize(obj Object) (uint64, error)
}

// ObjectCopier is an optional [Session] interface to override C_CopyObject.
// When unimplemented, [Module] copies copyable objects into session storage.
type ObjectCopier interface {
	CopyObject(obj Object, template []Attribute) (Object, error)
}

// Authenticator is an optional [Session] interface for PIN login and logout.
type Authenticator interface {
	Login(user UserType, pin []byte) error
	Logout() error
}

// PINManager is an optional [Session] interface for C_InitPIN and C_SetPIN.
type PINManager interface {
	InitPIN(pin []byte) error
	SetPIN(oldPIN, newPIN []byte) error
}

// KeyGenerator is an optional [Session] interface for C_GenerateKeyPair.
type KeyGenerator interface {
	GenerateKeyPair(mech Mechanism, pubTemplate, privTemplate []Attribute) (pub, priv Object, err error)
}

// ObjectManager is an optional [Session] interface for C_CreateObject and C_DestroyObject.
type ObjectManager interface {
	CreateObject(template []Attribute) (Object, error)
	DestroyObject(obj Object) error
}

// RandomSource is an optional [Session] interface for C_GenerateRandom and
// C_SeedRandom. When unimplemented, C_GenerateRandom uses crypto/rand.
type RandomSource interface {
	GenerateRandom(dst []byte) error
	SeedRandom(seed []byte) error
}

// ECDHKey is implemented by private keys supporting CKM_ECDH1_DERIVE (such as
// *ecdh.PrivateKey or a hardware smartcard key).
type ECDHKey interface {
	Public() crypto.PublicKey
	ECDH(remote *ecdh.PublicKey) ([]byte, error)
}

// Decapsulator is implemented by PKCS#11 v3.2 ML-KEM private keys supporting
// C_DecapsulateKey (satisfied by Go stdlib *mlkem.DecapsulationKey768 and
// *mlkem.DecapsulationKey1024, or a hardware smartcard key).
type Decapsulator interface {
	Decapsulate(ciphertext []byte) (sharedKey []byte, err error)
}

// ContextSigner is an optional interface implemented by ML-DSA private keys
// that accept an optional FIPS 204 context string (CK_SIGN_ADDITIONAL_CONTEXT).
type ContextSigner interface {
	crypto.Signer
	SignWithContext(msg, ctx []byte) ([]byte, error)
}
