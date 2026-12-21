package tonerset

import "strings"

const (
	Black   = "black"
	Cyan    = "cyan"
	Magenta = "magenta"
	Yellow  = "yellow"
)

func Canonical(color string) string {
	switch c := strings.ToLower(strings.TrimSpace(color)); c {
	case "k":
		return Black
	case "c":
		return Cyan
	case "m":
		return Magenta
	case "y":
		return Yellow
	default:
		return CanonicalName(c)
	}
}

func CanonicalName(color string) string {
	switch c := strings.ToLower(strings.TrimSpace(color)); c {
	case Black, Cyan, Magenta, Yellow:
		return c
	default:
		return ""
	}
}

type Set struct{ black, cyan, magenta, yellow bool }

func (s *Set) Add(canonical string) bool {
	switch canonical {
	case Black:
		s.black = true
	case Cyan:
		s.cyan = true
	case Magenta:
		s.magenta = true
	case Yellow:
		s.yellow = true
	default:
		return false
	}
	return true
}

func (s Set) HasChromatic() bool { return s.cyan || s.magenta || s.yellow }

func (s Set) BlackOnly() bool { return s.black && !s.HasChromatic() }

func (s Set) KCMY() bool { return s.black && s.cyan && s.magenta && s.yellow }

func Of(colors ...string) Set {
	var s Set
	for _, c := range colors {
		s.Add(c)
	}
	return s
}

func Complete(colors []string, colorCapable *bool) bool {
	s := Of(colors...)
	switch {
	case s.BlackOnly():
		return colorCapable != nil && !*colorCapable
	case s.KCMY():
		return colorCapable == nil || *colorCapable
	default:
		return false
	}
}
