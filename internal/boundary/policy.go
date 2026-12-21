package boundary

const Version = 1

const (
	ChannelSNMP = "snmp"
	ChannelIPP  = "ipp"
	ChannelWeb  = "web"
)

var Channels = []string{ChannelSNMP, ChannelIPP, ChannelWeb}

const (
	ClassInt      = "int"
	ClassOID      = "oid"
	ClassIdentity = "id"
	ClassLabel    = "lbl"
	ClassCode     = "code"
	ClassHex      = "hex"
	ClassRedacted = "redacted"
)

type Alias struct {
	PEN      uint32 `json:"pen"`
	Engine   uint32 `json:"engine"`
	Evidence string `json:"evidence"`
}

// ADR-0736
type Manufacturer struct {
	PEN      uint32 `json:"pen"`
	Branches []OID  `json:"branches"`
}

type Port struct {
	Protocol string `json:"protocol"`
	First    int    `json:"first"`
	Last     int    `json:"last"`
	Loopback bool   `json:"loopback,omitempty"`
	Purpose  string `json:"purpose"`
}

type SurveyBudget struct {
	RequestsPerSecond     int `json:"requests_per_second"`
	MaxRepetitions        int `json:"max_repetitions"`
	RequestTimeoutSeconds int `json:"request_timeout_seconds"`
	Retries               int `json:"retries"`
	PassBindings          int `json:"pass_bindings"`
	PassSeconds           int `json:"pass_seconds"`
	ConsecutiveTimeouts   int `json:"consecutive_timeouts"`
	ConcurrentDevices     int `json:"concurrent_devices"`
}

type ReadBudget struct {
	RequestsPerSecond int `json:"requests_per_second"`
	GetBatch          int `json:"get_batch"`
	PassBindings      int `json:"pass_bindings"`
	PassSeconds       int `json:"pass_seconds"`
}

type Cadence struct {
	ReadFloorHours       int `json:"read_floor_hours"`
	ForcedReadFloorHours int `json:"forced_read_floor_hours"`
	SurveyFloorDays      int `json:"survey_floor_days"`
	ResurveyFloorHours   int `json:"resurvey_floor_hours"`
}

type Budgets struct {
	Survey  SurveyBudget `json:"survey"`
	Read    ReadBudget   `json:"read"`
	Cadence Cadence      `json:"cadence"`
}

// ADR-0736
type Policy struct {
	Version              int            `json:"boundary_version"`
	StandardRoots        []OID          `json:"standard_roots"`
	ExactGets            []OID          `json:"exact_gets"`
	DenyRoots            []OID          `json:"deny_roots"`
	EnterpriseRoot       OID            `json:"enterprise_root"`
	GenericPENs          []uint32       `json:"generic_pens"`
	EngineAliases        []Alias        `json:"engine_aliases"`
	MaxEnterpriseRoots   int            `json:"max_enterprise_roots"`
	ManufacturerBranches []Manufacturer `json:"manufacturer_branches"`
	PrinterMIB           OID            `json:"printer_mib"`
	HrDevicePrinter      OID            `json:"hr_device_printer"`
	IdentityOIDs         []OID          `json:"identity_oids"`
	BinaryOIDs           []OID          `json:"binary_oids"`
	RedactedOIDs         []OID          `json:"redacted_oids"`
	CodeOIDs             []OID          `json:"code_oids"`
	ValueClasses         []string       `json:"value_classes"`
	SNMPOperations       []string       `json:"snmp_operations"`
	IPPOperations        []string       `json:"ipp_operations"`
	PrinterPorts         []Port         `json:"printer_ports"`
	DeniedPorts          []Port         `json:"denied_ports"`
	Budgets              Budgets        `json:"budgets"`
	Channels             []string       `json:"channels"`
}

func oids(texts ...string) []OID {
	out := make([]OID, len(texts))
	for i, text := range texts {
		out[i] = MustOID(text)
	}
	return out
}

// ADR-0645 ADR-0736
var V1 = Policy{
	Version: Version,
	StandardRoots: oids(
		"1.3.6.1.2.1.1",
		"1.3.6.1.2.1.25.3",
		"1.3.6.1.2.1.43",
		"1.3.6.1.4.1.2699.1.2",
	),
	ExactGets: oids(
		"1.3.6.1.2.1.2.2.1.6.1",
		"1.3.6.1.2.1.2.2.1.6.2",
		"1.3.6.1.2.1.2.2.1.6.3",
		"1.3.6.1.2.1.2.2.1.6.4",
	),
	DenyRoots: oids(
		"1.3.6.1.4.1.2699.1.1",
		"1.3.6.1.2.1.2",
		"1.3.6.1.2.1.3",
		"1.3.6.1.2.1.4",
		"1.3.6.1.2.1.6",
		"1.3.6.1.2.1.7",
		"1.3.6.1.2.1.10",
		"1.3.6.1.2.1.14",
		"1.3.6.1.2.1.15",
		"1.3.6.1.2.1.17",
		"1.3.6.1.2.1.23",
		"1.3.6.1.2.1.31",
		"1.3.6.1.2.1.48",
		"1.3.6.1.2.1.49",
		"1.3.6.1.2.1.50",
		"1.3.6.1.2.1.55",
		"1.3.6.1.2.1.25.3.7",
		"1.3.6.1.2.1.25.3.8",
		"1.3.6.1.2.1.25.4",
		"1.3.6.1.2.1.25.5",
		"1.3.6.1.2.1.25.6",
		"1.3.6.1.2.1.43.5.1.1.12",
		"1.3.6.1.2.1.43.5.1.1.13",
		"1.3.6.1.2.1.43.5.1.1.16",
		"1.3.6.1.2.1.43.14.1.1.9",
		"1.3.6.1.4.1.2699.1.2.1.2.1.1.2",
		"1.3.6.1.4.1.2699.1.2.1.2.1.1.7",
		"1.3.6.1.4.1.2699.1.2.1.3.1.1.4",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.10",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.11",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.12",
		"1.3.6.1.4.1.2021",
		"1.3.6.1.4.1.8072",
		"1.3.6.1.6",
	),
	EnterpriseRoot: MustOID("1.3.6.1.4.1"),
	GenericPENs:    []uint32{9, 311, 2021, 2699, 4413, 8072},
	EngineAliases: []Alias{
		{PEN: 674, Engine: 641, Evidence: "Dell printers built on Lexmark engines keep their page counters in Lexmark's tree (internal/vendor/vendor.go)"},
	},
	MaxEnterpriseRoots: 3,
	ManufacturerBranches: []Manufacturer{
		{PEN: 11, Branches: oids("1.3.6.1.4.1.11.2.3.9.4.2.1.1.3", "1.3.6.1.4.1.11.2.3.9.4.2.1.1.16", "1.3.6.1.4.1.11.2.3.9.4.2.1.2.2", "1.3.6.1.4.1.11.2.3.9.4.2.1.4")},
		{PEN: 253, Branches: oids("1.3.6.1.4.1.253.8.53.13")},
		{PEN: 367, Branches: oids("1.3.6.1.4.1.367.3.2.1.1", "1.3.6.1.4.1.367.3.2.1.2")},
		{PEN: 641, Branches: oids("1.3.6.1.4.1.641.2.1.2", "1.3.6.1.4.1.641.6.4")},
		{PEN: 1129, Branches: oids("1.3.6.1.4.1.1129.2.3.50.1.3.21.6")},
		{PEN: 1248, Branches: oids("1.3.6.1.4.1.1248.1.2.2.27")},
		{PEN: 1347, Branches: oids("1.3.6.1.4.1.1347.42.3", "1.3.6.1.4.1.1347.43.5", "1.3.6.1.4.1.1347.46.10")},
		{PEN: 1602, Branches: oids("1.3.6.1.4.1.1602.1.1.1", "1.3.6.1.4.1.1602.1.11")},
		{PEN: 2001, Branches: oids("1.3.6.1.4.1.2001.1.1.1.1.100")},
		{PEN: 2385, Branches: oids("1.3.6.1.4.1.2385.1.1.19")},
		{PEN: 2435, Branches: oids("1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5")},
		{PEN: 18334, Branches: oids("1.3.6.1.4.1.18334.1.1.1.5.7")},
		{PEN: 40093, Branches: oids("1.3.6.1.4.1.40093.1.1.3", "1.3.6.1.4.1.40093.6.4", "1.3.6.1.4.1.40093.8.1")},
	},
	PrinterMIB:      MustOID("1.3.6.1.2.1.43"),
	HrDevicePrinter: MustOID("1.3.6.1.2.1.25.3.1.5"),
	IdentityOIDs: oids(
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.2.2.1.6.1",
		"1.3.6.1.2.1.2.2.1.6.2",
		"1.3.6.1.2.1.2.2.1.6.3",
		"1.3.6.1.2.1.2.2.1.6.4",
		"1.3.6.1.2.1.25.3.2.1.3",
		"1.3.6.1.2.1.43.5.1.1.17",
		"1.3.6.1.4.1.2699.1.2.1.2.1.1.3",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.2.0",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0",
		"1.3.6.1.4.1.367.3.2.1.1.1.1.0",
		"1.3.6.1.4.1.367.3.2.1.2.1.4.0",
		"1.3.6.1.4.1.1347.43.5.1.1.1",
	),
	BinaryOIDs: oids(
		"1.3.6.1.2.1.25.3.5.1.2",
		"1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.8.0",
		"1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.10.0",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.2",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.4",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.1.5",
		"1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.2.0",
	),
	RedactedOIDs: oids(
		"1.3.6.1.2.1.1.4",
		"1.3.6.1.2.1.1.5",
		"1.3.6.1.2.1.1.6",
	),
	CodeOIDs: oids(
		"1.3.6.1.2.1.43.16.5.1.2",
		"1.3.6.1.2.1.43.18.1.1.8",
	),
	ValueClasses:   []string{ClassInt, ClassOID, ClassIdentity, ClassLabel, ClassCode, ClassHex, ClassRedacted},
	SNMPOperations: []string{"get", "getnext", "getbulk"},
	IPPOperations:  []string{"Get-Printer-Attributes"},
	PrinterPorts: []Port{
		{Protocol: "udp", First: 161, Last: 161, Purpose: "SNMP reads"},
		{Protocol: "tcp", First: 631, Last: 631, Purpose: "IPP Get-Printer-Attributes"},
		{Protocol: "tcp", First: 60000, Last: 65535, Loopback: true, Purpose: "IPP over USB through the local ipp-usb bridge"},
		{Protocol: "udp", First: 5353, Last: 5353, Purpose: "mDNS discovery queries"},
		{Protocol: "udp", First: 3702, Last: 3702, Purpose: "WS-Discovery probes"},
	},
	DeniedPorts: []Port{
		{Protocol: "tcp", First: 9100, Last: 9100, Purpose: "raw print port, never opened"},
	},
	Budgets: Budgets{
		Survey: SurveyBudget{
			RequestsPerSecond: 10, MaxRepetitions: 10, RequestTimeoutSeconds: 2, Retries: 1,
			PassBindings: 3000, PassSeconds: 180, ConsecutiveTimeouts: 3, ConcurrentDevices: 2,
		},
		Read:    ReadBudget{RequestsPerSecond: 20, GetBatch: 20, PassBindings: 400, PassSeconds: 60},
		Cadence: Cadence{ReadFloorHours: 24, ForcedReadFloorHours: 1, SurveyFloorDays: 7, ResurveyFloorHours: 24},
	},
	Channels: Channels,
}

func (p Policy) ValueRedacted(text string) bool { return p.valueIn(text, p.RedactedOIDs, true) }

func (p Policy) ValueIdentity(text string) bool { return p.valueIn(text, p.IdentityOIDs, false) }

func (p Policy) ValueCode(text string) bool { return p.valueIn(text, p.CodeOIDs, false) }

func (p Policy) valueIn(text string, roots []OID, malformed bool) bool {
	oid, err := ParseOID(text)
	if err != nil {
		return malformed
	}
	_, in := underAny(oid, roots)
	return in
}

func RequestsPerSecond(ceiling, local int) int {
	if local > 0 && local < ceiling {
		return local
	}
	return ceiling
}
