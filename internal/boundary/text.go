package boundary

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

const (
	LabelHashLength = 26
	MaxLabelBytes   = 64
	MaxCodeTokens   = 4
	Withheld        = "#"
)

var (
	codeTokenPattern = regexp.MustCompile(`^[A-Za-z]{0,4}-?[0-9]{2,6}([-.][0-9]{1,6}){0,3}$`)
	emailPattern     = regexp.MustCompile(`[^\s@]+@[^\s@]+\.[^\s@]+`)
	urlPattern       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://|\bwww\.`)
	uncPattern       = regexp.MustCompile(`\\\\`)
	ipv4Pattern      = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	ipv6Pattern      = regexp.MustCompile(`(?i)\b([0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|::`)
	macPattern       = regexp.MustCompile(`(?i)\b[0-9a-f]{2}([:-][0-9a-f]{2}){5}\b`)
	phonePattern     = regexp.MustCompile(`\+?\(?\d[\d ()/.-]{5,}\d`)
	hostPattern      = regexp.MustCompile(`(?i)\b[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63}){1,}\.[a-z]{2,24}\b`)
	hexCodePattern   = regexp.MustCompile(`^[0-9]{2}\.[0-9A-Fa-f]{2}(\.[0-9A-Fa-f]{2}){0,2}$`)
	drivePathPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9])[A-Za-z]:[\\/][^\s\\/]`)
	unixPathPattern  = regexp.MustCompile(`(?:^|[\s"'(=,;:<>\[])/[^\s/]*[A-Za-z][^\s/]*/[^\s/]`)
	addressPatterns  = []*regexp.Regexp{emailPattern, urlPattern, uncPattern, ipv4Pattern, ipv6Pattern, macPattern, hostPattern, drivePathPattern, unixPathPattern}
	textPatterns     = []*regexp.Regexp{emailPattern, urlPattern, uncPattern}
)

type Label struct {
	Clear *string `json:"s,omitempty"`
	Hash  string  `json:"h,omitempty"`
	Bytes int     `json:"n,omitempty"`
	Shape string  `json:"shape,omitempty"`
}

func Normalize(s string) string {
	return strings.Join(strings.Fields(norm.NFC.String(s)), " ")
}

func LabelHash(key []byte, label string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(Normalize(label)))
	sum := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(mac.Sum(nil))
	return strings.ToLower(sum[:LabelHashLength])
}

func Shape(label string) string {
	var b strings.Builder
	var last rune
	for _, r := range Normalize(label) {
		c := shapeClass(r)
		if c != last {
			b.WriteRune(c)
			last = c
		}
	}
	return b.String()
}

func shapeClass(r rune) rune {
	switch {
	case unicode.IsUpper(r):
		return 'A'
	case unicode.IsLower(r):
		return 'a'
	case unicode.IsDigit(r):
		return '9'
	case r == ' ':
		return ' '
	}
	return '.'
}

func HashedLabel(key []byte, label string) Label {
	n := Normalize(label)
	return Label{Hash: LabelHash(key, n), Bytes: len(n), Shape: Shape(n)}
}

func ClearLabel(label string) Label {
	n := Normalize(label)
	return Label{Clear: &n}
}

func Address(s string) bool { return LinkShaped(s) || phoneShaped(s) }

func LinkShaped(s string) bool {
	for _, p := range addressPatterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

func phoneShaped(s string) bool {
	for _, m := range phonePattern.FindAllString(s, -1) {
		if countDigits(m) >= 8 {
			return true
		}
	}
	return false
}

func TextAddress(s string) bool {
	for _, p := range textPatterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

func CodeToken(s string) bool {
	return codeTokenPattern.MatchString(s) && !ipv4Pattern.MatchString(s) && (hasLetter(s) || countDigits(s) < 8)
}

func alertCode(token string) bool {
	token = strings.Trim(token, joiners)
	return CodeToken(token) || (hexCodePattern.MatchString(token) && !ipv4Pattern.MatchString(token))
}

// ADR-0646 ADR-0736
func Mask(s string) (string, bool) { return mask(s, nil) }

// ADR-0646
func MaskAlert(s string) (string, bool) { return mask(s, alertCode) }

func mask(s string, keep func(string) bool) (string, bool) {
	out, probe, rest := scanTokens(s, keep)
	if LinkShaped(rest) || Address(probe) {
		return Withheld, false
	}
	return out, true
}

func Codes(s string) []string {
	masked, ok := MaskAlert(s)
	if !ok {
		return nil
	}
	var codes []string
	for _, field := range strings.FieldsFunc(masked, codeSeparator) {
		field = strings.Trim(field, joiners)
		if CodeToken(field) && !slices.Contains(codes, field) {
			codes = append(codes, field)
			if len(codes) == MaxCodeTokens {
				break
			}
		}
	}
	return codes
}

func codeSeparator(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(",;:()[]{}<>\"'=!?", r)
}

const joiners = "-_./"

func tokenRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(joiners, r)
}

func scanTokens(s string, keep func(string) bool) (out, probe, rest string) {
	var o, p, r strings.Builder
	changed := false
	start := -1
	flush := func(end int) {
		token := s[start:end]
		switch {
		case keep != nil && keep(token) && hasLetter(token):
			o.WriteString(token)
			p.WriteByte(' ')
			r.WriteByte(' ')
		case keep != nil && keep(token):
			o.WriteString(token)
			p.WriteString(token)
			r.WriteString(token)
		case maskable(token):
			o.WriteString(Withheld)
			p.WriteString(Withheld)
			r.WriteString(token)
			changed = true
		default:
			o.WriteString(token)
			p.WriteString(token)
			r.WriteString(token)
		}
		start = -1
	}
	for i, c := range s {
		if tokenRune(c) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			flush(i)
		}
		o.WriteRune(c)
		p.WriteRune(c)
		r.WriteRune(c)
	}
	if start >= 0 {
		flush(len(s))
	}
	if !changed {
		return s, p.String(), r.String()
	}
	return o.String(), p.String(), r.String()
}

func hasLetter(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

func maskable(token string) bool {
	parts := strings.FieldsFunc(token, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for _, part := range parts {
		if serialPart(part) {
			return true
		}
	}
	return false
}

func serialPart(part string) bool {
	letters, digits, run, best := 0, 0, 0, 0
	for _, r := range part {
		if unicode.IsDigit(r) {
			digits++
			run++
			best = max(best, run)
			continue
		}
		letters++
		run = 0
	}
	return best >= 6 || (letters+digits >= 8 && letters >= 2 && digits >= 2)
}

func countDigits(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsDigit(r) {
			n++
		}
	}
	return n
}

type Labeler struct {
	key     []byte
	clear   bool
	observe func(original string, label Label, ok bool)
}

func NewLabeler(key []byte, clear bool) Labeler {
	return Labeler{key: key, clear: clear}
}

// ADR-0736
func (l Labeler) Observed(observe func(original string, label Label, ok bool)) Labeler {
	l.observe = observe
	return l
}

// ADR-0646
func (l Labeler) Label(s string) (Label, bool) {
	label, ok := l.label(s)
	if l.observe != nil {
		l.observe(s, label, ok)
	}
	return label, ok
}

func (l Labeler) label(s string) (Label, bool) {
	n := Normalize(s)
	if n == "" || len(n) > MaxLabelBytes {
		return Label{}, false
	}
	masked, ok := Mask(n)
	if !ok {
		return Label{}, false
	}
	if l.clear && InVocabulary(masked) {
		return Label{Clear: &masked}, true
	}
	return HashedLabel(l.key, n), true
}
