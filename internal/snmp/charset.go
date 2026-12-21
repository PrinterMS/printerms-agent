package snmp

import (
	"strings"
	"unicode/utf8"
)

// ADR-0112
func decodeLegacyText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x80 {
			b.WriteByte(c)
			continue
		}
		b.WriteRune(cp1250High[c-0x80])
	}
	return b.String()
}

// ADR-0112
func DecodeLegacyText(s string) string { return decodeLegacyText(s) }

const hpPMLPrefix = "1.3.6.1.4.1.11.2.3.9.4.2."

// ADR-0112
func StripHPSymbolSet(oid string, raw []byte) []byte {
	if !strings.HasPrefix(strings.TrimPrefix(oid, "."), hpPMLPrefix) || len(raw) < 2 || raw[0] >= 0x20 {
		return raw
	}
	rest := []byte(strings.TrimRight(string(raw[2:]), "\x00"))
	for _, c := range rest {
		if c < 0x20 || c == 0x7f {
			return raw
		}
	}
	return rest
}

// ADR-0112
var cp1250High = [128]rune{
	'€', '�', '‚', '�', '„', '…', '†', '‡',
	'�', '‰', 'Š', '‹', 'Ś', 'Ť', 'Ž', 'Ź',
	'�', '‘', '’', '“', '”', '•', '–', '—',
	'�', '™', 'š', '›', 'ś', 'ť', 'ž', 'ź',
	' ', 'ˇ', '˘', 'Ł', '¤', 'Ą', '¦', '§',
	'¨', '©', 'Ş', '«', '¬', '­', '®', 'Ż',
	'°', '±', '˛', 'ł', '´', 'µ', '¶', '·',
	'¸', 'ą', 'ş', '»', 'Ľ', '˝', 'ľ', 'ż',
	'Ŕ', 'Á', 'Â', 'Ă', 'Ä', 'Ĺ', 'Ć', 'Ç',
	'Č', 'É', 'Ę', 'Ë', 'Ě', 'Í', 'Î', 'Ď',
	'Đ', 'Ń', 'Ň', 'Ó', 'Ô', 'Ő', 'Ö', '×',
	'Ř', 'Ů', 'Ú', 'Ű', 'Ü', 'Ý', 'Ţ', 'ß',
	'ŕ', 'á', 'â', 'ă', 'ä', 'ĺ', 'ć', 'ç',
	'č', 'é', 'ę', 'ë', 'ě', 'í', 'î', 'ď',
	'đ', 'ń', 'ň', 'ó', 'ô', 'ő', 'ö', '÷',
	'ř', 'ů', 'ú', 'ű', 'ü', 'ý', 'ţ', '˙',
}
