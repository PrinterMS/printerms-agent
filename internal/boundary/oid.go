package boundary

import (
	"errors"
	"strconv"
	"strings"
)

const maxOIDArcs = 64

var ErrMalformedOID = errors.New("malformed OID")

type OID []uint32

func ParseOID(text string) (OID, error) {
	text = strings.TrimPrefix(text, ".")
	if text == "" {
		return nil, ErrMalformedOID
	}
	parts := strings.Split(text, ".")
	if len(parts) > maxOIDArcs {
		return nil, ErrMalformedOID
	}
	oid := make(OID, len(parts))
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return nil, ErrMalformedOID
		}
		arc, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, ErrMalformedOID
		}
		oid[i] = uint32(arc)
	}
	return oid, nil
}

func MustOID(text string) OID {
	oid, err := ParseOID(text)
	if err != nil {
		panic("boundary: " + text + ": " + err.Error())
	}
	return oid
}

func (o OID) Under(root OID) bool {
	if len(o) < len(root) {
		return false
	}
	for i, arc := range root {
		if o[i] != arc {
			return false
		}
	}
	return true
}

func (o OID) Equal(other OID) bool {
	return len(o) == len(other) && o.Under(other)
}

func (o OID) String() string {
	var b strings.Builder
	for i, arc := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(arc), 10))
	}
	return b.String()
}

func (o OID) Append(arcs ...uint32) OID {
	out := make(OID, 0, len(o)+len(arcs))
	return append(append(out, o...), arcs...)
}

func underAny(oid OID, roots []OID) (OID, bool) {
	for _, root := range roots {
		if oid.Under(root) {
			return root, true
		}
	}
	return nil, false
}

func (o OID) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

func (o *OID) UnmarshalText(text []byte) error {
	parsed, err := ParseOID(string(text))
	if err != nil {
		return err
	}
	*o = parsed
	return nil
}

func Texts(oids []OID) []string {
	out := make([]string, len(oids))
	for i, oid := range oids {
		out[i] = oid.String()
	}
	return out
}
