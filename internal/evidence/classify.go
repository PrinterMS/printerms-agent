package evidence

import (
	"encoding/hex"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const minLabelEntryArcs = 8

var (
	deviceIDRoot = boundary.MustOID("1.3.6.1.4.1.2699.1.2.1.2.1.1.3")
	sysDescr     = boundary.MustOID("1.3.6.1.2.1.1.1.0")
)

var tagNames = map[snmp.ValueType]string{
	snmp.TypeInteger: TagInteger, snmp.TypeCounter32: TagCounter32, snmp.TypeCounter64: TagCounter64,
	snmp.TypeGauge32: TagGauge32, snmp.TypeUnsigned32: TagUnsigned32, snmp.TypeTimeTicks: TagTimeTicks,
	snmp.TypeOctetString: TagOctetString, snmp.TypeOID: TagOID, snmp.TypeIPAddress: TagIPAddress,
	snmp.TypeOpaque: TagOpaque, snmp.TypeBits: TagBits, snmp.TypeNsap: TagNsap,
}

type Classifier struct {
	labeler boundary.Labeler
	policy  boundary.Policy
}

func NewClassifier(labeler boundary.Labeler) Classifier {
	return Classifier{labeler: labeler, policy: boundary.V1}
}

// ADR-0648
func (c Classifier) Bindings(values []snmp.Value) []Binding {
	sorted := slices.Clone(values)
	slices.SortStableFunc(sorted, func(a, b snmp.Value) int { return compareOIDs(a.OID, b.OID) })
	sorted = slices.CompactFunc(sorted, func(a, b snmp.Value) bool { return a.OID == b.OID })
	rows := labelRows(sorted)
	out := make([]Binding, 0, len(sorted))
	for _, value := range sorted {
		if binding, ok := c.binding(value, rows); ok {
			out = append(out, binding)
		}
	}
	return out
}

func (c Classifier) binding(v snmp.Value, rows map[string][]string) (Binding, bool) {
	tag, ok := tagNames[v.Type]
	oid, err := boundary.ParseOID(v.OID)
	if !ok || err != nil {
		return Binding{}, false
	}
	b := Binding{OID: oid.String(), Tag: tag}
	switch {
	case c.policy.ValueRedacted(b.OID):
		return redacted(b, WhyClass), true
	case v.Type == snmp.TypeOctetString || v.Type == snmp.TypeBits:
	case v.Numeric() && v.Overflow:
		return redacted(b, WhyOverflow), true
	case v.Numeric():
		n := v.Int
		b.Class, b.Int = boundary.ClassInt, &n
		return b, true
	case v.Type == snmp.TypeOID:
		text := strings.TrimPrefix(string(v.Bytes), ".")
		if _, err := boundary.ParseOID(text); err != nil || text == "" {
			return redacted(b, WhyClass), true
		}
		b.Class, b.Str = boundary.ClassOID, &text
		return b, true
	default:
		return redacted(b, WhyClass), true
	}
	if c.policy.ValueIdentity(b.OID) && v.Type == snmp.TypeOctetString {
		return identity(b, oid, v.Bytes), true
	}
	if slices.ContainsFunc(c.policy.BinaryOIDs, oid.Under) {
		if len(v.Bytes) == 0 {
			return redacted(b, WhyClass), true
		}
		text := hex.EncodeToString(v.Bytes[:min(len(v.Bytes), MaxHexBytes)])
		b.Tag, b.Class, b.Str = TagOctetString, boundary.ClassHex, &text
		return b, true
	}
	if v.Type != snmp.TypeOctetString {
		return redacted(b, WhyClass), true
	}
	text := decodeText(b.OID, v.Bytes)
	if c.policy.ValueCode(b.OID) {
		if _, ok := boundary.MaskAlert(text); !ok {
			return redacted(b, WhyAddress), true
		}
		codes := boundary.Codes(text)
		if len(codes) == 0 {
			return redacted(b, WhyClass), true
		}
		b.Class, b.Codes = boundary.ClassCode, codes
		return b, true
	}
	if !labelCandidate(oid, rows) {
		return redacted(b, WhyClass), true
	}
	return c.label(b, text), true
}

func (c Classifier) label(b Binding, text string) Binding {
	normalized := boundary.Normalize(text)
	if normalized == "" || len(normalized) > boundary.MaxLabelBytes || !printable(normalized) {
		return redacted(b, WhyClass)
	}
	if _, ok := boundary.Mask(normalized); !ok {
		return redacted(b, WhyAddress)
	}
	l, ok := c.labeler.Label(normalized)
	if !ok {
		return redacted(b, WhyClass)
	}
	b.Class, b.Label = boundary.ClassLabel, &l
	return b
}

func redacted(b Binding, why string) Binding {
	b.Class, b.Why = boundary.ClassRedacted, why
	b.Int, b.Str, b.Label, b.Codes = nil, nil, nil, nil
	if why == WhyAddress {
		b.Tag = TagOctetString
	}
	return b
}

// ADR-0648 ADR-0736
func identity(b Binding, oid boundary.OID, raw []byte) Binding {
	limit := MaxIdentityBytes
	text := decodeText(b.OID, raw)
	if oid.Under(deviceIDRoot) {
		limit, text = MaxDeviceIDBytes, ReduceDeviceID(text)
	}
	switch {
	case oid.Equal(sysDescr):
		text = boundary.Normalize(text)
		switch {
		case boundary.LinkShaped(text):
			return redacted(b, WhyAddress)
		case text == "" || !printable(text):
			return redacted(b, WhyClass)
		}
	case text != "" && printable(text):
		if boundary.TextAddress(text) {
			return redacted(b, WhyAddress)
		}
	case len(raw) > 0:
		text = hex.EncodeToString(raw)
	default:
		return redacted(b, WhyClass)
	}
	text = truncate(text, limit)
	b.Class, b.Str = boundary.ClassIdentity, &text
	return b
}

// ADR-0736
func headerDevice(d Device) Device {
	d.Manufacturer = headerText(d.Manufacturer, MaxManufacturerBytes)
	d.Model = headerText(d.Model, MaxIdentityBytes)
	d.Firmware = headerText(d.Firmware, MaxIdentityBytes)
	return d
}

func headerText(text string, limit int) string {
	text = boundary.Normalize(text)
	if text == "" || !printable(text) || boundary.LinkShaped(text) {
		return ""
	}
	return truncate(text, limit)
}

func ReduceDeviceID(id string) string {
	var kept []string
	for _, field := range strings.Split(id, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(field), ":")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "MFG", "MANUFACTURER", "MDL", "MODEL", "SN", "SERN", "CMD", "COMMAND SET", "CLS", "CLASS":
			kept = append(kept, strings.TrimSpace(key)+":"+strings.TrimSpace(value))
		}
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, ";") + ";"
}

func decodeText(oid string, raw []byte) string {
	text := snmp.DecodeLegacyText(string(snmp.StripHPSymbolSet(oid, raw)))
	return strings.Trim(text, " \x00\t\r\n")
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func labelRows(values []snmp.Value) map[string][]string {
	rows := map[string][]string{}
	for _, v := range values {
		if !counterLike(v) {
			continue
		}
		arcs := strings.Split(v.OID, ".")
		for k := minLabelEntryArcs; k+1 < len(arcs); k++ {
			row := strings.Join(arcs[k+1:], ".")
			if row == "0" {
				continue
			}
			key := strings.Join(arcs[:k], ".") + "|" + row
			if !slices.Contains(rows[key], arcs[k]) {
				rows[key] = append(rows[key], arcs[k])
			}
		}
	}
	return rows
}

func counterLike(v snmp.Value) bool {
	switch v.Type {
	case snmp.TypeInteger, snmp.TypeCounter32, snmp.TypeCounter64, snmp.TypeGauge32, snmp.TypeUnsigned32:
		return !v.Overflow
	}
	return false
}

// ADR-0648
func labelCandidate(oid boundary.OID, rows map[string][]string) bool {
	arcs := strings.Split(oid.String(), ".")
	for k := minLabelEntryArcs; k+1 < len(arcs); k++ {
		row := strings.Join(arcs[k+1:], ".")
		if row == "0" {
			continue
		}
		for _, column := range rows[strings.Join(arcs[:k], ".")+"|"+row] {
			if column != arcs[k] {
				return true
			}
		}
	}
	return false
}

func compareOIDs(a, b string) int {
	as, bs := strings.Split(strings.TrimPrefix(a, "."), "."), strings.Split(strings.TrimPrefix(b, "."), ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] == bs[i] {
			continue
		}
		if len(as[i]) != len(bs[i]) {
			return len(as[i]) - len(bs[i])
		}
		return strings.Compare(as[i], bs[i])
	}
	return len(as) - len(bs)
}
