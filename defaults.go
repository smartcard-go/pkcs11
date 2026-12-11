package pkcs11

// BaseProvider supplies sensible default implementations of [Provider.Info] and
// [Finalizer.Finalize] so backends only need to implement Slots and override
// any methods they want to customize.
type BaseProvider struct {
	Manufacturer string
	Description  string
	Version      Version
}

// Info implements [Provider].
func (b BaseProvider) Info() LibraryInfo {
	mfg := b.Manufacturer
	if mfg == "" {
		mfg = "smartcard-go"
	}
	desc := b.Description
	if desc == "" {
		desc = "Go PKCS#11 v3.2 Provider"
	}
	ver := b.Version
	if ver == (Version{}) {
		ver = Version{Major: 1, Minor: 0}
	}
	return LibraryInfo{
		ManufacturerID:     mfg,
		LibraryDescription: desc,
		LibraryVersion:     ver,
	}
}

// Finalize implements [Finalizer] as a no-op.
func (BaseProvider) Finalize() error { return nil }

// BaseSlot provides a default [Slot.Info] implementation that backends can
// embed and selectively override.
type BaseSlot struct {
	SlotID          uint64
	Description     string
	Manufacturer    string
	Flags           SlotFlags
	HardwareVersion Version
	FirmwareVersion Version
}

// ID returns SlotID.
func (b BaseSlot) ID() uint64 { return b.SlotID }

// Info implements [Slot].
func (b BaseSlot) Info() SlotInfo {
	desc := b.Description
	if desc == "" {
		desc = "smartcard-go Virtual Slot"
	}
	mfg := b.Manufacturer
	if mfg == "" {
		mfg = "smartcard-go"
	}
	return SlotInfo{
		Description:     desc,
		ManufacturerID:  mfg,
		Flags:           b.Flags,
		HardwareVersion: b.HardwareVersion,
		FirmwareVersion: b.FirmwareVersion,
	}
}

// BaseToken provides default [Token.Info] and [MechanismLister.Mechanisms]
// implementations that backends can embed and selectively override.
type BaseToken struct {
	Label           string
	Manufacturer    string
	Model           string
	Serial          string
	Flags           TokenFlags
	MinPINLen       uint64
	MaxPINLen       uint64
	HardwareVersion Version
	FirmwareVersion Version
}

// Info implements [Token].
func (b BaseToken) Info() TokenInfo {
	label := b.Label
	if label == "" {
		label = "smartcard-go Token"
	}
	mfg := b.Manufacturer
	if mfg == "" {
		mfg = "smartcard-go"
	}
	model := b.Model
	if model == "" {
		model = "PKCS#11 v3.2"
	}
	serial := b.Serial
	if serial == "" {
		serial = "00000001"
	}
	flags := b.Flags
	if flags == 0 {
		flags = TokenInitialized
	}
	minPIN := b.MinPINLen
	maxPIN := b.MaxPINLen
	if maxPIN == 0 {
		minPIN = 4
		maxPIN = 64
	}
	return TokenInfo{
		Label:           label,
		ManufacturerID:  mfg,
		Model:           model,
		SerialNumber:    serial,
		Flags:           flags,
		MinPINLen:       minPIN,
		MaxPINLen:       maxPIN,
		HardwareVersion: b.HardwareVersion,
		FirmwareVersion: b.FirmwareVersion,
	}
}

// Mechanisms implements [MechanismLister] using [DefaultMechanisms].
func (BaseToken) Mechanisms() []MechanismInfo { return DefaultMechanisms() }

// BaseSession provides default no-op [Session.Close] and empty
// [Session.Objects] implementations. Optional extension interfaces
// ([Authenticator], [PINManager], [KeyGenerator], [ObjectManager],
// [RandomSource], [AttributeResolver], [AttributeSetter], [ObjectSizer],
// [ObjectCopier]) are intentionally omitted so [Module] provides its standard
// SDK fallbacks unless the embedding session implements them.
type BaseSession struct{}

// Close implements [Session] as a no-op.
func (BaseSession) Close() error { return nil }

// Objects implements [Session], returning no token objects by default.
func (BaseSession) Objects() ([]Object, error) { return nil, nil }
