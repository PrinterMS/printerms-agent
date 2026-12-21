package vendor

import (
	"strconv"
	"strings"
)

const enterprisePrefix = "1.3.6.1.4.1."

var byPEN = map[int]string{
	11:    "HP",
	236:   "Samsung",
	253:   "Xerox",
	367:   "Ricoh",
	641:   "Lexmark",
	674:   "Lexmark",
	1129:  "Toshiba",
	1248:  "Epson",
	1347:  "Kyocera",
	1602:  "Canon",
	2001:  "OKI",
	2385:  "Sharp",
	2435:  "Brother",
	18334: "Konica Minolta",
	40093: "Pantum",
	2590:  "Minolta",
}

type descrBrand struct {
	token string
	name  string
}

var descrBrands = []descrBrand{
	{"konica minolta", "Konica Minolta"},
	{"kyocera", "Kyocera"},
	{"ricoh", "Ricoh"},
	{"canon", "Canon"},
	{"hewlett-packard", "HP"},
	{"hewlett packard", "HP"},
	{"xerox", "Xerox"},
	{"lexmark", "Lexmark"},
	{"epson", "Epson"},
	{"brother", "Brother"},
	{"sharp", "Sharp"},
	{"toshiba", "Toshiba"},
	{"pantum", "Pantum"},
	{"samsung", "Samsung"},
	{"honeywell", "Honeywell"},
	{"intermec", "Honeywell"},
	{"triumph-adler", "Kyocera"},
	{"triumph adler", "Kyocera"},
	{"utax", "Kyocera"},
	{"copystar", "Kyocera"},
	{"develop", "Konica Minolta"},
	{"lanier", "Ricoh"},
	{"savin", "Ricoh"},
	{"gestetner", "Ricoh"},
	{"nashuatec", "Ricoh"},
	{"infotec", "Ricoh"},
	{"rex-rotary", "Ricoh"},
	{"oki", "OKI"},
	{"konica", "Konica"},
	{"minolta", "Minolta"},
}

func PENFromSysObjectID(sysObjectID string) (int, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(sysObjectID), ".")
	rest, ok := strings.CutPrefix(s, enterprisePrefix)
	if !ok {
		return 0, false
	}
	penStr := rest
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		penStr = rest[:dot]
	}
	pen, err := strconv.Atoi(penStr)
	if err != nil || pen <= 0 {
		return 0, false
	}
	return pen, true
}

func FromSysObjectID(sysObjectID string) string {
	if pen, ok := PENFromSysObjectID(sysObjectID); ok {
		return byPEN[pen]
	}
	return ""
}

func Detect(sysObjectID, sysDescr string) string {
	if name := FromSysObjectID(sysObjectID); name != "" {
		return name
	}
	return fromSysDescr(sysDescr)
}

func fromSysDescr(sysDescr string) string {
	lower := strings.ToLower(sysDescr)
	if lower == "hp" || strings.HasPrefix(lower, "hp ") {
		return "HP"
	}
	for _, brand := range descrBrands {
		if strings.Contains(lower, brand.token) {
			return brand.name
		}
	}
	return ""
}
