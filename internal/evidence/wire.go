package evidence

import (
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
)

const (
	Protocol      = 1
	ParserVersion = 1
)

const (
	ModeSurvey = "survey"
	ModeRead   = "read"
	ModeForced = "forced"
)

const (
	TagInteger     = "i"
	TagCounter32   = "c32"
	TagCounter64   = "c64"
	TagGauge32     = "g32"
	TagUnsigned32  = "u32"
	TagTimeTicks   = "tt"
	TagOctetString = "s"
	TagOID         = "oid"
	TagIPAddress   = "ip"
	TagOpaque      = "opaque"
	TagBits        = "bits"
	TagNsap        = "nsap"
)

const (
	WhyClass    = "class"
	WhyOverflow = "overflow"
	WhyAddress  = "address"
)

const (
	StateComplete    = "complete"
	StateTruncated   = "truncated"
	StateFailed      = "failed"
	StateUnsupported = "unsupported"
	StateSkipped     = "skipped"
)

const (
	MethodWalk = "walk"
	MethodGet  = "get"
)

const (
	SourceStandard = "standard"
	SourceSys      = boundary.SourceSys
	SourceHR       = boundary.SourceHR
	SourceAlias    = boundary.SourceAlias
)

const (
	MaxReadingsPerBatch  = 8
	MaxBindings          = 12000
	MaxCoverage          = 256
	MaxIPPValues         = 512
	MaxIdentityBytes     = 255
	MaxManufacturerBytes = 128
	MaxDeviceIDBytes     = 512
	MaxHexBytes          = 512
	MaxPENs              = 8
)

type Reading struct {
	Device   Device   `json:"device"`
	Boundary int      `json:"boundary"`
	Manifest string   `json:"manifest"`
	PlanID   string   `json:"plan_id,omitempty"`
	Mode     string   `json:"mode"`
	Cursor   string   `json:"cursor,omitempty"`
	Channels []string `json:"channels"`
	Parser   int      `json:"parser"`
	Snapshot Snapshot `json:"snapshot"`
}

type Device struct {
	Serial       string `json:"serial"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Firmware     string `json:"firmware,omitempty"`
	IP           string `json:"ip,omitempty"`
	MAC          string `json:"mac,omitempty"`
}

type Snapshot struct {
	CapturedAt time.Time   `json:"captured_at"`
	Stable     *bool       `json:"stable,omitempty"`
	Identity   *Identity   `json:"identity,omitempty"`
	SNMP       []Binding   `json:"snmp,omitempty"`
	Coverage   []Coverage  `json:"coverage,omitempty"`
	IPP        []IPPValue  `json:"ipp,omitempty"`
	IPPState   string      `json:"ipp_state,omitempty"`
	HTTP       []HTTPValue `json:"http,omitempty"`
	HTTPPages  []HTTPPage  `json:"http_pages,omitempty"`
}

type Identity struct {
	SysObjectID string  `json:"sys_object_id,omitempty"`
	PENSys      int64   `json:"pen_sys,omitempty"`
	PENHR       []int64 `json:"pen_hr"`
	Aliases     []int64 `json:"aliases"`
}

type Binding struct {
	OID   string          `json:"o"`
	Class string          `json:"t"`
	Tag   string          `json:"a"`
	Int   *int64          `json:"i,omitempty"`
	Str   *string         `json:"s,omitempty"`
	Label *boundary.Label `json:"l,omitempty"`
	Codes []string        `json:"c,omitempty"`
	Why   string          `json:"why,omitempty"`
}

type Coverage struct {
	Root   string `json:"root"`
	Method string `json:"m"`
	State  string `json:"s"`
	Last   string `json:"last,omitempty"`
	Source string `json:"src"`
	Budget bool   `json:"budget,omitempty"`
}

type IPPValue struct {
	Name string  `json:"n"`
	Int  *int64  `json:"i,omitempty"`
	Str  *string `json:"s,omitempty"`
}

type HTTPValue struct {
	Entry string           `json:"p"`
	Label []boundary.Label `json:"l"`
	Int   *int64           `json:"i"`
}

type HTTPPage struct {
	Entry string `json:"p"`
	State string `json:"s"`
}
