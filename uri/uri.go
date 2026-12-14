// Package uri parses, formats, and matches RFC 7512 PKCS#11 URIs.
//
// Example URI:
//
//	pkcs11:model=YubiKey%205%20PIV;manufacturer=Yubico;serial=15473040;token=YubiKey%20PIV;id=%9a;object=YubiKey%20PIV%209A;type=private?pin-value=123456
package uri

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/smartcard-go/pkcs11"
)

// URI represents a parsed RFC 7512 PKCS#11 URI.
type URI struct {
	// Path attributes (RFC 7512 §2.3).
	Token               string
	Manufacturer        string
	Serial              string
	Model               string
	LibraryManufacturer string
	LibraryDescription  string
	LibraryVersion      string
	Object              string
	Type                string // "public", "private", "cert", "secret-key", or "data"
	ID                  []byte
	HasID               bool
	SlotDescription     string
	SlotManufacturer    string
	SlotID              *uint64
	PathExtras          map[string]string

	// Query attributes (RFC 7512 §2.3).
	PINValue    string
	PINSource   string
	ModuleName  string
	ModulePath  string
	QueryExtras map[string][]string
}

// Parse parses an RFC 7512 PKCS#11 URI string.
func Parse(raw string) (*URI, error) {
	if len(raw) < len("pkcs11:") || !strings.EqualFold(raw[:len("pkcs11:")], "pkcs11:") {
		return nil, fmt.Errorf("pkcs11/uri: missing pkcs11: scheme")
	}
	rest := raw[len("pkcs11:"):]

	pathPart, queryPart, hasQuery := strings.Cut(rest, "?")
	u := &URI{}

	if pathPart != "" {
		seenPath := make(map[string]struct{})
		for part := range strings.SplitSeq(pathPart, ";") {
			if part == "" {
				return nil, fmt.Errorf("pkcs11/uri: empty path attribute")
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok || k == "" {
				return nil, fmt.Errorf("pkcs11/uri: malformed path attribute %q", part)
			}
			if _, dup := seenPath[k]; dup {
				return nil, fmt.Errorf("pkcs11/uri: duplicate path attribute %q", k)
			}
			seenPath[k] = struct{}{}

			switch k {
			case "id":
				rawID, err := percentDecodeBytes(v)
				if err != nil {
					return nil, fmt.Errorf("pkcs11/uri: invalid id %q: %w", v, err)
				}
				u.ID = rawID
				u.HasID = true
			case "slot-id":
				s, err := percentDecodeString(v)
				if err != nil {
					return nil, fmt.Errorf("pkcs11/uri: invalid slot-id %q: %w", v, err)
				}
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("pkcs11/uri: invalid slot-id %q: %w", s, err)
				}
				u.SlotID = &n
			case "type":
				s, err := percentDecodeString(v)
				if err != nil {
					return nil, fmt.Errorf("pkcs11/uri: invalid type %q: %w", v, err)
				}
				switch s {
				case "public", "private", "cert", "secret-key", "data":
					u.Type = s
				default:
					return nil, fmt.Errorf("pkcs11/uri: unsupported object type %q", s)
				}
			case "token", "manufacturer", "serial", "model",
				"library-manufacturer", "library-description", "library-version",
				"object", "slot-description", "slot-manufacturer":
				s, err := percentDecodeString(v)
				if err != nil {
					return nil, fmt.Errorf("pkcs11/uri: invalid %s %q: %w", k, v, err)
				}
				switch k {
				case "token":
					u.Token = s
				case "manufacturer":
					u.Manufacturer = s
				case "serial":
					u.Serial = s
				case "model":
					u.Model = s
				case "library-manufacturer":
					u.LibraryManufacturer = s
				case "library-description":
					u.LibraryDescription = s
				case "library-version":
					u.LibraryVersion = s
				case "object":
					u.Object = s
				case "slot-description":
					u.SlotDescription = s
				case "slot-manufacturer":
					u.SlotManufacturer = s
				}
			default:
				s, err := percentDecodeString(v)
				if err != nil {
					return nil, fmt.Errorf("pkcs11/uri: invalid %s %q: %w", k, v, err)
				}
				if u.PathExtras == nil {
					u.PathExtras = make(map[string]string)
				}
				u.PathExtras[k] = s
			}
		}
	}

	if hasQuery && queryPart != "" {
		seenSingle := make(map[string]struct{})
		for part := range strings.SplitSeq(queryPart, "&") {
			if part == "" {
				return nil, fmt.Errorf("pkcs11/uri: empty query attribute")
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok || k == "" {
				return nil, fmt.Errorf("pkcs11/uri: malformed query attribute %q", part)
			}
			s, err := percentDecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("pkcs11/uri: invalid query %s %q: %w", k, v, err)
			}
			switch k {
			case "pin-value", "pin-source", "module-name", "module-path":
				if _, dup := seenSingle[k]; dup {
					return nil, fmt.Errorf("pkcs11/uri: duplicate query attribute %q", k)
				}
				seenSingle[k] = struct{}{}
				switch k {
				case "pin-value":
					u.PINValue = s
				case "pin-source":
					u.PINSource = s
				case "module-name":
					u.ModuleName = s
				case "module-path":
					u.ModulePath = s
				}
			default:
				if u.QueryExtras == nil {
					u.QueryExtras = make(map[string][]string)
				}
				u.QueryExtras[k] = append(u.QueryExtras[k], s)
			}
		}
	}

	return u, nil
}

// FromObject builds a canonical RFC 7512 URI identifying a token object.
func FromObject(tok pkcs11.TokenInfo, class pkcs11.ObjectClass, label string, id []byte) *URI {
	u := &URI{
		Model:        strings.TrimSpace(tok.Model),
		Manufacturer: strings.TrimSpace(tok.ManufacturerID),
		Serial:       strings.TrimSpace(tok.SerialNumber),
		Token:        strings.TrimSpace(tok.Label),
		Object:       label,
	}
	if len(id) > 0 {
		u.ID = bytes.Clone(id)
		u.HasID = true
	}
	if typ, ok := TypeForClass(class); ok {
		u.Type = typ
	}
	return u
}

// TypeForClass converts a [pkcs11.ObjectClass] to its RFC 7512 "type" value.
func TypeForClass(class pkcs11.ObjectClass) (string, bool) {
	switch class {
	case pkcs11.ClassPublicKey:
		return "public", true
	case pkcs11.ClassPrivateKey:
		return "private", true
	case pkcs11.ClassCertificate:
		return "cert", true
	case pkcs11.ClassSecretKey:
		return "secret-key", true
	case pkcs11.ClassData:
		return "data", true
	default:
		return "", false
	}
}

// ObjectClass converts the URI's Type attribute to a [pkcs11.ObjectClass].
func (u *URI) ObjectClass() (pkcs11.ObjectClass, bool) {
	switch u.Type {
	case "public":
		return pkcs11.ClassPublicKey, true
	case "private":
		return pkcs11.ClassPrivateKey, true
	case "cert":
		return pkcs11.ClassCertificate, true
	case "secret-key":
		return pkcs11.ClassSecretKey, true
	case "data":
		return pkcs11.ClassData, true
	default:
		return 0, false
	}
}

// ObjectTemplate builds a PKCS#11 attribute search template from the URI's
// object-level attributes (type, object/label, id).
func (u *URI) ObjectTemplate() []pkcs11.Attribute {
	var tmpl []pkcs11.Attribute
	if cls, ok := u.ObjectClass(); ok {
		tmpl = append(tmpl, pkcs11.AttrUlong(pkcs11.AttrClass, uint64(cls)))
	}
	if u.Object != "" {
		tmpl = append(tmpl, pkcs11.AttrString(pkcs11.AttrLabel, u.Object))
	}
	if u.HasID || len(u.ID) > 0 {
		tmpl = append(tmpl, pkcs11.AttrBytes(pkcs11.AttrID, u.ID))
	}
	return tmpl
}

// MatchLibrary reports whether info satisfies all library-level URI attributes.
func (u *URI) MatchLibrary(info pkcs11.LibraryInfo) bool {
	if u.LibraryManufacturer != "" && strings.TrimSpace(info.ManufacturerID) != u.LibraryManufacturer {
		return false
	}
	if u.LibraryDescription != "" && strings.TrimSpace(info.LibraryDescription) != u.LibraryDescription {
		return false
	}
	if u.LibraryVersion != "" {
		if !matchVersion(u.LibraryVersion, info.LibraryVersion) {
			return false
		}
	}
	return true
}

// MatchSlot reports whether slotID and info satisfy all slot-level URI attributes.
func (u *URI) MatchSlot(slotID uint64, info pkcs11.SlotInfo) bool {
	if u.SlotID != nil && *u.SlotID != slotID {
		return false
	}
	if u.SlotDescription != "" && strings.TrimSpace(info.Description) != u.SlotDescription {
		return false
	}
	if u.SlotManufacturer != "" && strings.TrimSpace(info.ManufacturerID) != u.SlotManufacturer {
		return false
	}
	return true
}

// MatchToken reports whether info satisfies all token-level URI attributes.
func (u *URI) MatchToken(info pkcs11.TokenInfo) bool {
	if u.Token != "" && strings.TrimSpace(info.Label) != u.Token {
		return false
	}
	if u.Manufacturer != "" && strings.TrimSpace(info.ManufacturerID) != u.Manufacturer {
		return false
	}
	if u.Serial != "" && strings.TrimSpace(info.SerialNumber) != u.Serial {
		return false
	}
	if u.Model != "" && strings.TrimSpace(info.Model) != u.Model {
		return false
	}
	return true
}

// ResolvePIN resolves the PIN from pin-value or a file: pin-source URI.
// If neither is specified, it returns (nil, false, nil).
//
// Callers should zero the returned slice via clear(pin) once done.
// For safety, non-file schemes (such as "|command") are rejected rather than executed.
func (u *URI) ResolvePIN() ([]byte, bool, error) {
	if u.PINValue != "" && u.PINSource != "" {
		return nil, false, errors.New("pkcs11/uri: both pin-value and pin-source are specified")
	}
	if u.PINValue != "" {
		return []byte(u.PINValue), true, nil
	}
	if u.PINSource == "" {
		return nil, false, nil
	}
	parsed, err := url.Parse(u.PINSource)
	if err != nil {
		return nil, false, fmt.Errorf("pkcs11/uri: invalid pin-source %q: %w", u.PINSource, err)
	}
	if !strings.EqualFold(parsed.Scheme, "file") {
		return nil, false, fmt.Errorf("pkcs11/uri: unsupported pin-source scheme %q (only file: is supported)", parsed.Scheme)
	}
	path := parsed.Path
	if path == "" && parsed.Opaque != "" {
		path = parsed.Opaque
	}
	if path == "" {
		return nil, false, fmt.Errorf("pkcs11/uri: empty file path in pin-source %q", u.PINSource)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("pkcs11/uri: read pin-source %q: %w", path, err)
	}
	// Strip a single trailing newline (LF or CRLF) as is standard for PIN files.
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	return data, true, nil
}

// String formats u as a canonical RFC 7512 PKCS#11 URI.
func (u *URI) String() string {
	return u.format(false)
}

// Redacted formats u as an RFC 7512 PKCS#11 URI with pin-value omitted for safe logging.
func (u *URI) Redacted() string {
	return u.format(true)
}

func (u *URI) format(redactPIN bool) string {
	var pathAttrs []string
	addPath := func(k, v string) {
		if v != "" {
			pathAttrs = append(pathAttrs, k+"="+percentEncodePath(v))
		}
	}
	addPath("model", u.Model)
	addPath("manufacturer", u.Manufacturer)
	addPath("serial", u.Serial)
	addPath("token", u.Token)
	addPath("library-manufacturer", u.LibraryManufacturer)
	addPath("library-description", u.LibraryDescription)
	addPath("library-version", u.LibraryVersion)
	addPath("slot-description", u.SlotDescription)
	addPath("slot-manufacturer", u.SlotManufacturer)
	if u.SlotID != nil {
		pathAttrs = append(pathAttrs, "slot-id="+strconv.FormatUint(*u.SlotID, 10))
	}
	if u.HasID || len(u.ID) > 0 {
		pathAttrs = append(pathAttrs, "id="+percentEncodeBytes(u.ID))
	}
	addPath("object", u.Object)
	if u.Type != "" {
		pathAttrs = append(pathAttrs, "type="+u.Type)
	}
	if len(u.PathExtras) > 0 {
		keys := make([]string, 0, len(u.PathExtras))
		for k := range u.PathExtras {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			pathAttrs = append(pathAttrs, k+"="+percentEncodePath(u.PathExtras[k]))
		}
	}

	var queryAttrs []string
	addQuery := func(k, v string) {
		if v != "" {
			queryAttrs = append(queryAttrs, k+"="+percentEncodeQuery(v))
		}
	}
	if !redactPIN {
		addQuery("pin-value", u.PINValue)
	}
	addQuery("pin-source", u.PINSource)
	addQuery("module-name", u.ModuleName)
	addQuery("module-path", u.ModulePath)
	if len(u.QueryExtras) > 0 {
		keys := make([]string, 0, len(u.QueryExtras))
		for k := range u.QueryExtras {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, v := range u.QueryExtras[k] {
				queryAttrs = append(queryAttrs, k+"="+percentEncodeQuery(v))
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("pkcs11:")
	sb.WriteString(strings.Join(pathAttrs, ";"))
	if len(queryAttrs) > 0 {
		sb.WriteByte('?')
		sb.WriteString(strings.Join(queryAttrs, "&"))
	}
	return sb.String()
}

func matchVersion(spec string, v pkcs11.Version) bool {
	if majStr, minStr, hasMinor := strings.Cut(spec, "."); hasMinor {
		maj, err1 := strconv.ParseUint(majStr, 10, 8)
		min, err2 := strconv.ParseUint(minStr, 10, 8)
		return err1 == nil && err2 == nil && uint8(maj) == v.Major && uint8(min) == v.Minor
	}
	maj, err := strconv.ParseUint(spec, 10, 8)
	return err == nil && uint8(maj) == v.Major
}

// RFC 7512 §2.3 pk11-pchar unreserved set for path values.
func isPathSafe(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '-', '.', '_', '~', ':', '[', ']', '@', '!', '$', '\'', '(', ')', '*', '+', ',', '=':
		return true
	}
	return false
}

// RFC 7512 §2.3 pk11-qchar unreserved set for query values (adds '/' and '?').
func isQuerySafe(b byte) bool {
	if isPathSafe(b) {
		return true
	}
	return b == '/' || b == '?'
}

const hexUpper = "0123456789ABCDEF"
const hexLower = "0123456789abcdef"

func percentEncodePath(s string) string {
	return percentEncode(s, isPathSafe)
}

func percentEncodeQuery(s string) string {
	return percentEncode(s, isQuerySafe)
}

func percentEncode(s string, safe func(byte) bool) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		if safe(b) {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hexUpper[b>>4])
			sb.WriteByte(hexUpper[b&0x0f])
		}
	}
	return sb.String()
}

func percentEncodeBytes(raw []byte) string {
	var sb strings.Builder
	sb.Grow(len(raw) * 3)
	for _, b := range raw {
		sb.WriteByte('%')
		sb.WriteByte(hexLower[b>>4])
		sb.WriteByte(hexLower[b&0x0f])
	}
	return sb.String()
}

func percentDecodeBytes(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) {
				return nil, fmt.Errorf("truncated percent-escape")
			}
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("invalid percent-escape %q", s[i:i+3])
			}
			out = append(out, hi<<4|lo)
			i += 2
		} else {
			out = append(out, s[i])
		}
	}
	return out, nil
}

func percentDecodeString(s string) (string, error) {
	b, err := percentDecodeBytes(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
