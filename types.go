package pkcs11

import (
	"crypto"
	"encoding/binary"
)

// Version is a PKCS#11 major.minor version (CK_VERSION).
type Version struct {
	Major uint8
	Minor uint8
}

// LibraryInfo describes the PKCS#11 library returned by C_GetInfo.
type LibraryInfo struct {
	ManufacturerID     string
	LibraryDescription string
	LibraryVersion     Version
}

// SlotFlags are CK_SLOT_INFO.flags bits.
type SlotFlags uint64

const (
	SlotTokenPresent    SlotFlags = 0x00000001
	SlotRemovableDevice SlotFlags = 0x00000002
	SlotHardwareSlot    SlotFlags = 0x00000004
)

// SlotInfo describes a PKCS#11 slot (CK_SLOT_INFO).
type SlotInfo struct {
	Description     string
	ManufacturerID  string
	Flags           SlotFlags
	HardwareVersion Version
	FirmwareVersion Version
}

// TokenFlags are CK_TOKEN_INFO.flags bits.
type TokenFlags uint64

const (
	TokenRNG                TokenFlags = 0x00000001
	TokenWriteProtected     TokenFlags = 0x00000002
	TokenLoginRequired      TokenFlags = 0x00000004
	TokenUserPINInitialized TokenFlags = 0x00000008
	TokenProtectedAuthPath  TokenFlags = 0x00000100
	TokenInitialized        TokenFlags = 0x00000400
	TokenUserPINCountLow    TokenFlags = 0x00010000
	TokenUserPINFinalTry    TokenFlags = 0x00020000
	TokenUserPINLocked      TokenFlags = 0x00040000
	TokenUserPINToBeChanged TokenFlags = 0x00080000
	TokenSOPINCountLow      TokenFlags = 0x00100000
	TokenSOPINFinalTry      TokenFlags = 0x00200000
	TokenSOPINLocked        TokenFlags = 0x00400000
	TokenSOPINToBeChanged   TokenFlags = 0x00800000
)

// TokenInfo describes a PKCS#11 token (CK_TOKEN_INFO).
type TokenInfo struct {
	Label           string
	ManufacturerID  string
	Model           string
	SerialNumber    string
	Flags           TokenFlags
	SessionCount    uint64
	RWSessionCount  uint64
	MinPINLen       uint64
	MaxPINLen       uint64
	HardwareVersion Version
	FirmwareVersion Version
}

// WaitForSlotEvent flags (CKF_*).
const (
	WaitDontBlock uint64 = 0x00000001
)

// UserType identifies the Cryptoki user role (CK_USER_TYPE).
type UserType uint64

const (
	UserSO              UserType = 0
	UserNormal          UserType = 1
	UserContextSpecific UserType = 2
)

// SessionFlags are CK_SESSION_INFO.flags bits.
type SessionFlags uint64

const (
	SessionRWSession     SessionFlags = 0x00000002
	SessionSerialSession SessionFlags = 0x00000004
)

// SessionState is CK_STATE.
type SessionState uint64

const (
	StateROPublicSession SessionState = 0
	StateROUserFunctions SessionState = 1
	StateRWPublicSession SessionState = 2
	StateRWUserFunctions SessionState = 3
	StateRWSOFunctions   SessionState = 4
)

// SessionInfo describes an open session (CK_SESSION_INFO).
type SessionInfo struct {
	SlotID      uint64
	State       SessionState
	Flags       SessionFlags
	DeviceError uint64
}

// ObjectClass is CK_OBJECT_CLASS (CKO_*).
type ObjectClass uint64

const (
	ClassData        ObjectClass = 0x00000000
	ClassCertificate ObjectClass = 0x00000001
	ClassPublicKey   ObjectClass = 0x00000002
	ClassPrivateKey  ObjectClass = 0x00000003
	ClassSecretKey   ObjectClass = 0x00000004
)

// CertificateType is CK_CERTIFICATE_TYPE (CKC_*).
type CertificateType uint64

const (
	CertX509 CertificateType = 0x00000000
)

// KeyType is CK_KEY_TYPE (CKK_*).
type KeyType uint64

const (
	KeyRSA           KeyType = 0x00000000
	KeyEC            KeyType = 0x00000003
	KeyGenericSecret KeyType = 0x00000010
	KeyAES           KeyType = 0x0000001F
	KeyECEdwards     KeyType = 0x00000040
	KeyECMontgomery  KeyType = 0x00000041
	KeyMLKEM         KeyType = 0x00000049
	KeyMLDSA         KeyType = 0x0000004A
)

// ParameterSet is CKA_PARAMETER_SET for PKCS#11 v3.2 ML-DSA and ML-KEM keys.
type ParameterSet uint64

const (
	ParamMLDSA44   ParameterSet = 0x00000001
	ParamMLDSA65   ParameterSet = 0x00000002
	ParamMLDSA87   ParameterSet = 0x00000003
	ParamMLKEM512  ParameterSet = 0x00000001
	ParamMLKEM768  ParameterSet = 0x00000002
	ParamMLKEM1024 ParameterSet = 0x00000003
)

// AttributeType is CK_ATTRIBUTE_TYPE (CKA_*).
type AttributeType uint64

const (
	AttrClass                   AttributeType = 0x00000000
	AttrToken                   AttributeType = 0x00000001
	AttrPrivate                 AttributeType = 0x00000002
	AttrLabel                   AttributeType = 0x00000003
	AttrUniqueID                AttributeType = 0x00000004
	AttrApplication             AttributeType = 0x00000010
	AttrValue                   AttributeType = 0x00000011
	AttrObjectID                AttributeType = 0x00000012
	AttrCertificateType         AttributeType = 0x00000080
	AttrIssuer                  AttributeType = 0x00000081
	AttrSerialNumber            AttributeType = 0x00000082
	AttrTrusted                 AttributeType = 0x00000086
	AttrCertificateCategory     AttributeType = 0x00000087
	AttrJavaMIDPSecurityDomain  AttributeType = 0x00000088
	AttrURL                     AttributeType = 0x00000089
	AttrHashOfSubjectPublicKey  AttributeType = 0x0000008A
	AttrHashOfIssuerPublicKey   AttributeType = 0x0000008B
	AttrNameHashAlgorithm       AttributeType = 0x0000008C
	AttrCheckValue              AttributeType = 0x00000090
	AttrKeyType                 AttributeType = 0x00000100
	AttrSubject                 AttributeType = 0x00000101
	AttrID                      AttributeType = 0x00000102
	AttrSensitive               AttributeType = 0x00000103
	AttrEncrypt                 AttributeType = 0x00000104
	AttrDecrypt                 AttributeType = 0x00000105
	AttrWrap                    AttributeType = 0x00000106
	AttrUnwrap                  AttributeType = 0x00000107
	AttrSign                    AttributeType = 0x00000108
	AttrSignRecover             AttributeType = 0x00000109
	AttrVerify                  AttributeType = 0x0000010A
	AttrVerifyRecover           AttributeType = 0x0000010B
	AttrDerive                  AttributeType = 0x0000010C
	AttrStartDate               AttributeType = 0x00000110
	AttrEndDate                 AttributeType = 0x00000111
	AttrModulus                 AttributeType = 0x00000120
	AttrModulusBits             AttributeType = 0x00000121
	AttrPublicExponent          AttributeType = 0x00000122
	AttrPrivateExponent         AttributeType = 0x00000123
	AttrPrime1                  AttributeType = 0x00000124
	AttrPrime2                  AttributeType = 0x00000125
	AttrExponent1               AttributeType = 0x00000126
	AttrExponent2               AttributeType = 0x00000127
	AttrCoefficient             AttributeType = 0x00000128
	AttrPublicKeyInfo           AttributeType = 0x00000129
	AttrValueLen                AttributeType = 0x00000161
	AttrExtractable             AttributeType = 0x00000162
	AttrLocal                   AttributeType = 0x00000163
	AttrNeverExtractable        AttributeType = 0x00000164
	AttrAlwaysSensitive         AttributeType = 0x00000165
	AttrKeyGenMechanism         AttributeType = 0x00000166
	AttrModifiable              AttributeType = 0x00000170
	AttrCopyable                AttributeType = 0x00000171
	AttrDestroyable             AttributeType = 0x00000172
	AttrECParams                AttributeType = 0x00000180
	AttrECPoint                 AttributeType = 0x00000181
	AttrAlwaysAuthenticate      AttributeType = 0x00000202
	AttrWrapWithTrusted         AttributeType = 0x00000210
	AttrWrapTemplate            AttributeType = 0x40000211
	AttrUnwrapTemplate          AttributeType = 0x40000212
	AttrDeriveTemplate          AttributeType = 0x40000213
	AttrAllowedMechanisms       AttributeType = 0x40000600
	AttrParameterSet            AttributeType = 0x0000061D
	AttrEncapsulate             AttributeType = 0x00000633
	AttrDecapsulate             AttributeType = 0x00000634
)

// Attribute is a typed PKCS#11 attribute (CK_ATTRIBUTE).
// Value holds the raw PKCS#11 byte representation; use [AttrBool], [AttrUlong],
// [AttrString], or [AttrBytes] to construct attributes cleanly.
type Attribute struct {
	Type  AttributeType
	Value []byte
}

// AttrBytes constructs a raw byte-slice attribute.
func AttrBytes(t AttributeType, v []byte) Attribute {
	cp := make([]byte, len(v))
	copy(cp, v)
	return Attribute{Type: t, Value: cp}
}

// AttrString constructs a UTF-8 string attribute.
func AttrString(t AttributeType, s string) Attribute {
	return Attribute{Type: t, Value: []byte(s)}
}

// AttrBool constructs a CK_BBOOL attribute (1 byte: 0x00 or 0x01).
func AttrBool(t AttributeType, b bool) Attribute {
	v := byte(0)
	if b {
		v = 1
	}
	return Attribute{Type: t, Value: []byte{v}}
}

// UlongSize is the byte size of CK_ULONG on the target C ABI (4 on Windows
// LLP64 and 32-bit platforms, 8 on 64-bit LP64 Unix platforms). It is set by
// the platform-specific ulong_*.go file so pure-Go attributes match the C ABI.
var UlongSize = nativeUlongSize()

// AttrUlong encodes a CK_ULONG attribute using the native C ABI width and endianness.
func AttrUlong(t AttributeType, v uint64) Attribute {
	return Attribute{Type: t, Value: EncodeUlong(v)}
}

// EncodeUlong encodes v as a native-width little-endian CK_ULONG.
func EncodeUlong(v uint64) []byte {
	if UlongSize == 4 {
		b := make([]byte, 4)
		binary.NativeEndian.PutUint32(b, uint32(v))
		return b
	}
	b := make([]byte, 8)
	binary.NativeEndian.PutUint64(b, v)
	return b
}

// EncodeUnavailableUlong encodes CK_UNAVAILABLE_INFORMATION (~0UL) using the
// native C ABI width.
func EncodeUnavailableUlong() []byte {
	if UlongSize == 4 {
		return EncodeUlong(0xFFFFFFFF)
	}
	return EncodeUlong(^uint64(0))
}

// DecodeUlong decodes a native-width CK_ULONG byte slice.
func DecodeUlong(b []byte) (uint64, bool) {
	if UlongSize == 4 && len(b) == 4 {
		return uint64(binary.NativeEndian.Uint32(b)), true
	}
	if len(b) == 8 {
		return binary.NativeEndian.Uint64(b), true
	}
	if len(b) == 4 {
		return uint64(binary.NativeEndian.Uint32(b)), true
	}
	return 0, false
}

// MechanismType is CK_MECHANISM_TYPE (CKM_*).
type MechanismType uint64

const (
	MechRSAKeyPairGen         MechanismType = 0x00000000
	MechRSAPKCS               MechanismType = 0x00000001
	MechRSAPKCSOAEP           MechanismType = 0x00000009
	MechRSAPKCSPSS            MechanismType = 0x0000000D
	MechSHA1RSAPKCS           MechanismType = 0x00000006
	MechSHA256RSAPKCS         MechanismType = 0x00000040
	MechSHA384RSAPKCS         MechanismType = 0x00000041
	MechSHA512RSAPKCS         MechanismType = 0x00000042
	MechSHA256RSAPKCSPSS      MechanismType = 0x00000043
	MechSHA384RSAPKCSPSS      MechanismType = 0x00000044
	MechSHA512RSAPKCSPSS      MechanismType = 0x00000045
	MechSHA1RSAPKCSPSS        MechanismType = 0x0000000E
	MechSHA1                  MechanismType = 0x00000220
	MechSHA256                MechanismType = 0x00000250
	MechSHA384                MechanismType = 0x00000260
	MechSHA512                MechanismType = 0x00000270
	MechECKeyPairGen          MechanismType = 0x00001040
	MechECDSA                 MechanismType = 0x00001041
	MechECDSASHA1             MechanismType = 0x00001042
	MechECDSASHA256           MechanismType = 0x00001044
	MechECDSASHA384           MechanismType = 0x00001045
	MechECDSASHA512           MechanismType = 0x00001046
	MechECDH1Derive           MechanismType = 0x00001050
	MechECEdwardsKeyPairGen   MechanismType = 0x00001055
	MechECMontgomeryKeyPairGn MechanismType = 0x00001056
	MechEdDSA                 MechanismType = 0x00001057
	MechMLKEMKeyPairGen       MechanismType = 0x0000000F
	MechMLKEM                 MechanismType = 0x00000017
	MechMLDSAKeyPairGen       MechanismType = 0x0000001C
	MechMLDSA                 MechanismType = 0x0000001D
)

// Mask Generation Function constants (CKG_*).
const (
	MGF1SHA1   uint64 = 0x00000001
	MGF1SHA256 uint64 = 0x00000002
	MGF1SHA384 uint64 = 0x00000003
	MGF1SHA512 uint64 = 0x00000004
)

// KDF constants for ECDH1_DERIVE (CKD_*).
const (
	KDFNull uint64 = 0x00000001
)

// MechanismFlags are CK_MECHANISM_INFO.flags bits (CKF_*).
type MechanismFlags uint64

const (
	MechFlagHardware        MechanismFlags = 0x00000001
	MechFlagEncrypt         MechanismFlags = 0x00000100
	MechFlagDecrypt         MechanismFlags = 0x00000200
	MechFlagDigest          MechanismFlags = 0x00000400
	MechFlagSign            MechanismFlags = 0x00000800
	MechFlagVerify          MechanismFlags = 0x00002000
	MechFlagGenerateKeyPair MechanismFlags = 0x00010000
	MechFlagDerive          MechanismFlags = 0x00080000
	MechFlagECFP            MechanismFlags = 0x00100000
	MechFlagECNamedCurve    MechanismFlags = 0x00800000
	MechFlagECUncompress    MechanismFlags = 0x01000000
	MechFlagEncapsulate     MechanismFlags = 0x10000000
	MechFlagDecapsulate     MechanismFlags = 0x20000000
)

// MechanismInfo describes a supported mechanism (CK_MECHANISM_INFO).
type MechanismInfo struct {
	Type       MechanismType
	MinKeySize uint64
	MaxKeySize uint64
	Flags      MechanismFlags
}

// Mechanism specifies a Cryptoki mechanism and optional typed parameter.
// Parameter may be nil, *PSSParams, *OAEPParams, *ECDHParams,
// *SignAdditionalContext, or raw []byte.
type Mechanism struct {
	Type      MechanismType
	Parameter any
}

// PSSParams mirrors CK_RSA_PKCS_PSS_PARAMS.
type PSSParams struct {
	HashAlg MechanismType
	MGF     uint64
	SaltLen uint64
}

// OAEPParams mirrors CK_RSA_PKCS_OAEP_PARAMS.
type OAEPParams struct {
	HashAlg MechanismType
	MGF     uint64
	Source  uint64
	Label   []byte
}

// ECDHParams mirrors CK_ECDH1_DERIVE_PARAMS.
type ECDHParams struct {
	KDF        uint64
	SharedData []byte
	PublicData []byte
}

// SignAdditionalContext mirrors PKCS#11 v3.2 CK_SIGN_ADDITIONAL_CONTEXT (used by CKM_ML_DSA).
type SignAdditionalContext struct {
	HedgeVariant uint64
	Context      []byte
}

func hashForMechanism(m MechanismType) (crypto.Hash, bool) {
	switch m {
	case MechSHA1, MechSHA1RSAPKCS, MechSHA1RSAPKCSPSS, MechECDSASHA1:
		return crypto.SHA1, true
	case MechSHA256, MechSHA256RSAPKCS, MechSHA256RSAPKCSPSS, MechECDSASHA256:
		return crypto.SHA256, true
	case MechSHA384, MechSHA384RSAPKCS, MechSHA384RSAPKCSPSS, MechECDSASHA384:
		return crypto.SHA384, true
	case MechSHA512, MechSHA512RSAPKCS, MechSHA512RSAPKCSPSS, MechECDSASHA512:
		return crypto.SHA512, true
	default:
		return 0, false
	}
}
