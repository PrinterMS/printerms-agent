package devicewalk

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

const (
	ProfileVersion    = 6
	maxBindings       = 12000
	maxKeptText       = 64
	maxKeptVendorText = 16
	maxBinaryBytes    = 64
	rootPause         = 200 * time.Millisecond
	sanitizedSerial   = "SANITIZED-1"
)

// ADR-0100
var standardRoots = boundary.Texts(boundary.V1.StandardRoots)

// ADR-0100
var serialOIDs = map[string]struct{}{
	"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0": {},
	"1.3.6.1.4.1.367.3.2.1.2.1.4.0":      {},
}

// ADR-0100
var binaryOIDs = []string{
	"1.3.6.1.2.1.25.3.5.1.2.",
	"1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.8.0",
	"1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.10.0",
	"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.2.",
	"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.4.",
	"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.5.",
	"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.2.0",
}

func isBinaryOID(oid string) bool {
	return slices.ContainsFunc(binaryOIDs, func(entry string) bool {
		return oid == entry || (strings.HasSuffix(entry, ".") && strings.HasPrefix(oid, entry))
	})
}

// ADR-0736
func isVendorBranch(oid string) bool {
	parsed, err := boundary.ParseOID(oid)
	return err == nil && slices.ContainsFunc(boundary.V1.Branches(parsed), parsed.Under)
}

func isSerialOID(oid string) bool {
	if strings.HasPrefix(oid, snmp.OIDPrtGeneralSerialNumberColumn+".") {
		return true
	}
	_, ok := serialOIDs[oid]
	return ok
}

// ADR-0736
func Roots(sysObjectID string) []string {
	roots := append([]string(nil), standardRoots...)
	if oid, err := boundary.ParseOID(sysObjectID); err == nil {
		roots = append(roots, boundary.Texts(boundary.V1.Branches(oid))...)
	}
	return roots
}

type Identity struct {
	Manufacturer string
	Model        string
	Firmware     string
	Serial       string
	SysObjectID  string
}

type Stats struct {
	Roots          int      `json:"roots"`
	Bindings       int      `json:"bindings"`
	Redacted       int      `json:"redacted"`
	Dropped        int      `json:"dropped"`
	TruncatedRoots []string `json:"truncated_roots,omitempty"`
	FailedRoots    []string `json:"failed_roots,omitempty"`
	DurationMillis int64    `json:"duration_ms"`
	ProfileVersion int      `json:"profile_version"`
}

var ErrNothingCollected = errors.New("device walk collected no bindings")

type rootFilter interface {
	Allows(root string) bool
}

func Walk(ctx context.Context, sess snmp.Session, id Identity, fixtureID string, now time.Time) (snmpfixture.Fixture, Stats, error) {
	start := time.Now()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return snmpfixture.Fixture{}, Stats{}, fmt.Errorf("walk key: %w", err)
	}
	r := redactor{key: key, serial: strings.TrimSpace(id.Serial), model: strings.TrimSpace(id.Model)}
	stats := Stats{ProfileVersion: ProfileVersion}
	fixture := snmpfixture.Fixture{
		SchemaVersion: snmpfixture.SchemaVersion,
		ID:            fixtureID,
		Evidence:      snmpfixture.Evidence{Level: "field", CapturedAt: now.UTC().Format(time.RFC3339)},
		Device: snmpfixture.Device{
			Manufacturer: orUnknown(r.text(id.Manufacturer)), Model: orUnknown(r.text(id.Model)),
			Firmware: orUnknown(r.text(id.Firmware)), Serial: sanitizedSerial,
		},
	}
	filter, _ := sess.(rootFilter)
	for i, root := range Roots(id.SysObjectID) {
		if filter != nil && !filter.Allows(root) {
			continue
		}
		if ctx.Err() != nil || stats.Bindings >= maxBindings {
			stats.TruncatedRoots = append(stats.TruncatedRoots, root)
			continue
		}
		if i > 0 {
			select {
			case <-ctx.Done():
				stats.TruncatedRoots = append(stats.TruncatedRoots, root)
				continue
			case <-time.After(rootPause):
			}
		}
		stats.Roots++
		pdus, err := sess.Walk(root)
		truncated := errors.Is(err, snmp.ErrWalkLimit)
		if err != nil && !truncated {
			stats.FailedRoots = append(stats.FailedRoots, root)
			continue
		}
		walk := snmpfixture.Walk{Root: root}
		seen := map[string]struct{}{}
		for _, pdu := range pdus {
			oid := strings.TrimPrefix(pdu.OID, ".")
			if !strings.HasPrefix(oid+".", root+".") {
				continue
			}
			if _, dup := seen[oid]; dup {
				continue
			}
			seen[oid] = struct{}{}
			if dropped(oid) {
				stats.Dropped++
				continue
			}
			if stats.Bindings >= maxBindings {
				truncated = true
				break
			}
			binding, redacted := r.binding(oid, pdu)
			if redacted {
				stats.Redacted++
			}
			walk.Bindings = append(walk.Bindings, binding)
			stats.Bindings++
		}
		if truncated {
			stats.TruncatedRoots = append(stats.TruncatedRoots, root)
		}
		if len(walk.Bindings) > 0 {
			fixture.Walks = append(fixture.Walks, walk)
		}
	}
	stats.DurationMillis = time.Since(start).Milliseconds()
	if stats.Bindings == 0 {
		return snmpfixture.Fixture{}, stats, ErrNothingCollected
	}
	fixture.Evidence.Notes = notes(stats)
	if err := fixture.Validate(); err != nil {
		return snmpfixture.Fixture{}, stats, fmt.Errorf("device walk fixture invalid: %w", err)
	}
	return fixture, stats, nil
}

// ADR-0645
func dropped(oid string) bool {
	return boundary.V1.Denied(oid) || boundary.V1.ValueRedacted(oid)
}

func orUnknown(value string) string {
	if strings.TrimSpace(value) == "" {
		return "UNKNOWN"
	}
	return value
}

func notes(stats Stats) string {
	parts := []string{fmt.Sprintf("automatic redacted device walk, profile v%d", stats.ProfileVersion)}
	if len(stats.TruncatedRoots) > 0 {
		parts = append(parts, "truncated: "+strings.Join(stats.TruncatedRoots, ","))
	}
	if len(stats.FailedRoots) > 0 {
		parts = append(parts, "failed: "+strings.Join(stats.FailedRoots, ","))
	}
	out := strings.Join(parts, "; ")
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out
}

var (
	ipv4Pattern     = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	ipv6Pattern     = regexp.MustCompile(`(?i)\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}\b`)
	macPattern      = regexp.MustCompile(`(?i)\b[0-9a-f]{2}([:-][0-9a-f]{2}){5}\b`)
	emailPattern    = regexp.MustCompile(`[^\s@]+@[^\s@]+`)
	urlPattern      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://`)
	uncPattern      = regexp.MustCompile(`\\\\[^\\\s]+`)
	hostnamePattern = regexp.MustCompile(`(?i)\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(local|lan|home|corp|internal|intra|com|net|org|hu|eu|de|at|io)\b`)
	phonePattern    = regexp.MustCompile(`(\+\d[\d\s()./-]{7,}\d)|(\b\d{2,4}[\s/-]\d{3,4}[\s/-]\d{3,4}\b)`)
)

type redactor struct {
	key    []byte
	serial string
	model  string
}

// ADR-0100
func (r redactor) binding(oid string, pdu snmp.PDU) (snmpfixture.Binding, bool) {
	if pdu.IsInt {
		value := pdu.Int
		return snmpfixture.Binding{OID: oid, Type: "integer", Integer: &value}, false
	}
	if isBinaryOID(oid) && !pdu.IsOID && len(pdu.Bytes) <= maxBinaryBytes && !r.containsSerial(pdu.Bytes) {
		value := hex.EncodeToString(pdu.Bytes)
		return snmpfixture.Binding{OID: oid, Type: "bytes_hex", BytesHex: &value}, false
	}
	raw := snmp.StripHPSymbolSet(oid, pdu.Bytes)
	text := strings.TrimRight(string(raw), "\x00")
	if !utf8.ValidString(text) && mostlyASCII(text) {
		text = snmp.DecodeLegacyText(text)
	}
	if text != "" && isSerialOID(oid) {
		value := sanitizedSerial
		return snmpfixture.Binding{OID: oid, Type: "string", String: &value}, true
	}
	if pdu.IsOID {
		if value, ok := snmpfixture.OIDValue(text); ok {
			return snmpfixture.Binding{OID: oid, Type: "oid", String: &value}, false
		}
	}
	value, redacted := r.value(raw, text, isVendorBranch(oid))
	if !redacted && !boundary.V1.ValueIdentity(oid) {
		value, redacted = maskText(oid, value)
	}
	return snmpfixture.Binding{OID: oid, Type: "string", String: &value}, redacted
}

// ADR-0646
func maskText(oid, text string) (string, bool) {
	if measurementText(text) {
		return text, false
	}
	masker := boundary.Mask
	if boundary.V1.ValueCode(oid) {
		masker = boundary.MaskAlert
	}
	masked, ok := masker(text)
	if !ok {
		return fmt.Sprintf("<redacted address len=%d>", len(text)), true
	}
	return masked, masked != text
}

func (r redactor) containsSerial(raw []byte) bool {
	return len(r.serial) >= 4 && strings.Contains(strings.ToLower(string(raw)), strings.ToLower(r.serial))
}

func mostlyASCII(text string) bool {
	ascii := 0
	for i := 0; i < len(text); i++ {
		if text[i] < 0x80 {
			ascii++
		}
	}
	return len(text) >= 3 && ascii*4 >= len(text)*3
}

// ADR-0100
func (r redactor) value(raw []byte, text string, vendorText bool) (string, bool) {
	if text == "" {
		return "", false
	}
	if !printable(text) || len(text) > maxKeptText {
		return r.digest(raw), true
	}
	if vendorText {
		if masked, ok := maskVendorText(text); ok {
			return masked, true
		}
	}
	return r.redactText(text)
}

var (
	numericTextPattern = regexp.MustCompile(`^[+-]?\d+([.,]\d+)?$`)
	versionTextPattern = regexp.MustCompile(`^(?i:[a-z]{1,4}[ ._-]?)?\d+([._-]\d+)+(?i:[a-z]{1,2}\d*)?$`)
	hexTextPattern     = regexp.MustCompile(`^(?i:(0x)?[0-9a-f]+|[0-9a-f]{2}([ :-][0-9a-f]{2})+)$`)
)

// ADR-0100
func maskVendorText(text string) (string, bool) {
	if len(text) <= maxKeptVendorText || measurementText(text) {
		return "", false
	}
	return fmt.Sprintf("<redacted text len=%d>", len(text)), true
}

func measurementText(text string) bool {
	trimmed := strings.TrimSpace(text)
	return numericTextPattern.MatchString(trimmed) || hexTextPattern.MatchString(trimmed) ||
		(strings.Contains(trimmed, ".") && versionTextPattern.MatchString(trimmed))
}

func (r redactor) text(value string) string {
	out, _ := r.redactText(strings.TrimSpace(value))
	return out
}

func (r redactor) redactText(text string) (string, bool) {
	out := text
	if len(r.serial) >= 4 {
		if strings.EqualFold(strings.TrimSpace(out), r.serial) {
			return sanitizedSerial, true
		}
		out = replaceFold(out, r.serial, sanitizedSerial)
	}
	if out == text && len(r.model) >= 4 && strings.EqualFold(strings.TrimSpace(out), r.model) {
		return out, false
	}
	for _, rule := range []struct {
		kind    string
		pattern *regexp.Regexp
	}{
		{"email", emailPattern}, {"url", urlPattern}, {"unc", uncPattern}, {"mac", macPattern},
		{"ipv4", ipv4Pattern}, {"ipv6", ipv6Pattern}, {"host", hostnamePattern}, {"phone", phonePattern},
	} {
		if rule.pattern.MatchString(out) {
			return fmt.Sprintf("<redacted %s len=%d>", rule.kind, len(text)), true
		}
	}
	return out, out != text
}

func (r redactor) digest(raw []byte) string {
	mac := hmac.New(sha256.New, r.key)
	mac.Write(raw)
	return fmt.Sprintf("<bytes len=%d hmac=%s>", len(raw), hex.EncodeToString(mac.Sum(nil))[:16])
}

func printable(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if !unicode.IsPrint(r) && r != ' ' {
			return false
		}
	}
	return true
}

func replaceFold(haystack, needle, replacement string) string {
	lowerHay, lowerNeedle := strings.ToLower(haystack), strings.ToLower(needle)
	if !strings.Contains(lowerHay, lowerNeedle) || len(lowerHay) != len(haystack) {
		return haystack
	}
	var b strings.Builder
	for {
		i := strings.Index(lowerHay, lowerNeedle)
		if i < 0 {
			b.WriteString(haystack)
			return b.String()
		}
		b.WriteString(haystack[:i])
		b.WriteString(replacement)
		haystack, lowerHay = haystack[i+len(needle):], lowerHay[i+len(needle):]
	}
}
