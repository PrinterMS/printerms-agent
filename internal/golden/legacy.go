package golden

import (
	"fmt"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type legacyReading struct {
	Baseline                 *baseline               `json:"baseline"`
	BaselineError            string                  `json:"baseline_error,omitempty"`
	Counters                 counters                `json:"counters"`
	CountersError            string                  `json:"counters_error,omitempty"`
	MarkerCounter            markerCounter           `json:"marker_counter"`
	MarkerCounterError       string                  `json:"marker_counter_error,omitempty"`
	StandardSerial           string                  `json:"standard_serial"`
	VendorSerial             string                  `json:"vendor_serial"`
	DefinedSerial            string                  `json:"defined_serial"`
	VendorCounters           vendorCounters          `json:"vendor_counters"`
	CounterSelectionRevision int                     `json:"counter_selection_revision"`
	Supplies                 map[string]supplyResult `json:"supplies"`
	Status                   status                  `json:"status"`
	StatusError              string                  `json:"status_error,omitempty"`
	Alerts                   []alert                 `json:"alerts"`
	AlertsComplete           bool                    `json:"alerts_complete"`
	AlertsError              string                  `json:"alerts_error,omitempty"`
	ConsoleText              string                  `json:"console_text"`
	ConsoleTextError         string                  `json:"console_text_error,omitempty"`
	ProvenMonochromeEngine   bool                    `json:"proven_monochrome_engine"`
}

type baseline struct {
	SysObjectID            string   `json:"sys_object_id"`
	SysDescr               string   `json:"sys_descr"`
	Manufacturer           string   `json:"manufacturer"`
	Model                  string   `json:"model"`
	Firmware               string   `json:"firmware"`
	Serial                 string   `json:"serial"`
	TotalCount             *int64   `json:"total_count"`
	CounterUnit            string   `json:"counter_unit"`
	UptimeSeconds          *int64   `json:"uptime_seconds"`
	PrinterStatus          string   `json:"printer_status"`
	PrinterStatusAvailable bool     `json:"printer_status_available"`
	ErrorBits              []string `json:"error_bits"`
	Supplies               []supply `json:"supplies"`
}

type supply struct {
	Description string `json:"description"`
	Class       string `json:"class"`
	Color       string `json:"color"`
	Percent     *int16 `json:"percent"`
	Status      string `json:"status"`
	LevelRaw    *int64 `json:"level_raw"`
	MaxCapacity *int64 `json:"max_capacity"`
	Unit        string `json:"unit"`
}

type counters struct {
	Total         *int64 `json:"total"`
	TotalUnit     string `json:"total_unit"`
	TotalWrapBits uint8  `json:"total_wrap_bits"`
	UptimeSeconds *int64 `json:"uptime_seconds"`
}

type markerCounter struct {
	Total *int64 `json:"total"`
	Unit  string `json:"unit"`
}

type vendorCounters struct {
	Supported                 bool   `json:"supported"`
	Total                     *int64 `json:"total"`
	Mono                      *int64 `json:"mono"`
	Color                     *int64 `json:"color"`
	Print                     *int64 `json:"print"`
	Copy                      *int64 `json:"copy"`
	Scan                      *int64 `json:"scan"`
	Fax                       *int64 `json:"fax"`
	ScanSource                string `json:"scan_source"`
	Serial                    string `json:"serial"`
	Model                     string `json:"model"`
	TotalIncludesUnsplitPages bool   `json:"total_includes_unsplit_pages"`
	TotalIsMarkerLife         bool   `json:"total_is_marker_life"`
	SplitWithheld             bool   `json:"split_withheld"`
	ColorWithheld             bool   `json:"color_withheld"`
	TotalWithheld             bool   `json:"total_withheld"`
	HasSplit                  bool   `json:"has_split"`
	SplitReported             bool   `json:"split_reported"`
	ColorObserved             bool   `json:"color_observed"`
}

type supplyResult struct {
	Supplies []supply `json:"supplies"`
	Source   string   `json:"source"`
	Error    string   `json:"error,omitempty"`
}

type status struct {
	PrinterStatus               string   `json:"printer_status"`
	ErrorBits                   []string `json:"error_bits"`
	PageTotal                   *int64   `json:"page_total"`
	DetectedErrorStateAvailable bool     `json:"detected_error_state_available"`
	ConsoleText                 string   `json:"console_text"`
	Alerts                      []alert  `json:"alerts"`
	AlertsComplete              bool     `json:"alerts_complete"`
	AlertsAvailable             bool     `json:"alerts_available"`
	ConsoleAvailable            bool     `json:"console_available"`
	VendorErrorsAvailable       bool     `json:"vendor_errors_available"`
	VendorFaults                []fault  `json:"vendor_faults"`
}

type alert struct {
	Index       string `json:"index"`
	Severity    int32  `json:"severity"`
	Training    int32  `json:"training"`
	Group       int32  `json:"group"`
	Code        int32  `json:"code"`
	Description string `json:"description"`
}

type fault struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

var colorModes = []struct {
	name string
	mode snmp.DeviceColorMode
}{
	{"unknown", snmp.DeviceColorModeUnknown},
	{"monochrome", snmp.DeviceColorModeMonochromeCertified},
	{"color", snmp.DeviceColorModeColorCertified},
}

var supplySources = map[snmp.SupplyCollectionSource]string{
	snmp.SupplySourceStandard:         "standard",
	snmp.SupplySourceVendor:           "vendor",
	snmp.SupplySourceStandardFallback: "standard_fallback",
}

func readLegacy(sess snmp.Session, in Input) ([]byte, error) {
	selection, err := selectCollectors(in)
	if err != nil {
		return nil, err
	}
	manufacturer := in.Device.Manufacturer
	var out legacyReading
	if b, err := snmp.CollectBaseline(sess); err != nil {
		out.BaselineError = err.Error()
	} else {
		out.Baseline = toBaseline(b)
	}
	c, err := snmp.CollectCounters(sess)
	out.Counters = counters{Total: c.Total, TotalUnit: c.TotalUnit, TotalWrapBits: c.TotalWrapBits, UptimeSeconds: c.UptimeSec}
	out.CountersError = errorText(err)
	m, err := snmp.CollectMarkerCounter(sess)
	out.MarkerCounter, out.MarkerCounterError = markerCounter{Total: m.Total, Unit: m.Unit}, errorText(err)
	out.StandardSerial = snmp.CollectStandardSerial(sess)
	out.VendorSerial = snmp.CollectDefinedSerial(sess, snmp.VendorSerialOIDs(manufacturer))
	out.DefinedSerial = snmp.CollectDefinedSerial(sess, selection.SerialOIDs)
	v, supported := snmp.CollectVendorCountersWithDefinitions(sess, manufacturer, selection.CounterStrategy, selection.ScalarCounter, selection.IndexedCounter)
	out.VendorCounters = toVendorCounters(v, supported)
	out.CounterSelectionRevision = snmp.CounterSelectionRevision(manufacturer, selection.CounterStrategy)
	out.Supplies = map[string]supplyResult{}
	for _, colorMode := range colorModes {
		list, source, err := snmp.CollectSuppliesWithDefinitionsAndColorMode(
			sess, manufacturer, selection.TonerStrategy, selection.ScalarToners, selection.IndexedToner, colorMode.mode)
		out.Supplies[colorMode.name] = supplyResult{Supplies: toSupplies(list), Source: supplySources[source], Error: errorText(err)}
	}
	st, err := snmp.CollectStatusWithDefinitions(sess, selection.ErrorStrategy, selection.ScalarErrors, selection.IndexedError)
	out.Status, out.StatusError = toStatus(st), errorText(err)
	alerts, complete, err := snmp.CollectAlerts(sess)
	out.Alerts, out.AlertsComplete, out.AlertsError = toAlerts(alerts), complete, errorText(err)
	console, err := snmp.CollectConsoleText(sess)
	out.ConsoleText, out.ConsoleTextError = console, errorText(err)
	out.ProvenMonochromeEngine = snmp.ProvenMonochromeEngine(sess)
	return Encode(out)
}

func selectCollectors(in Input) (modeldefs.Selection, error) {
	selection := modeldefs.Selection{CounterStrategy: "builtin:auto", TonerStrategy: "builtin:auto", ErrorStrategy: "builtin:standard"}
	if in.Definition == nil {
		return selection, nil
	}
	resolved, matched, err := modeldefs.ResolveDefinition(*in.Definition, modeldefs.Identity{
		Manufacturer: in.Device.Manufacturer, Model: in.Device.Model, Firmware: in.Device.Firmware,
		SysObjectID: in.SysObjectID, SysDescr: in.SysDescr,
	})
	if err != nil {
		return modeldefs.Selection{}, err
	}
	if !matched {
		return modeldefs.Selection{}, fmt.Errorf("definition %s does not match the device", in.Definition.ID)
	}
	return resolved, nil
}

func toBaseline(b snmp.Baseline) *baseline {
	return &baseline{
		SysObjectID: b.SysObjectID, SysDescr: b.SysDescr, Manufacturer: b.Manufacturer, Model: b.Model, Firmware: b.Firmware,
		Serial: b.Serial, TotalCount: b.TotalCount, CounterUnit: b.CounterUnit, UptimeSeconds: b.UptimeSec,
		PrinterStatus: b.PrinterStatus, PrinterStatusAvailable: b.PrinterStatusAvailable, ErrorBits: b.ErrorBits,
		Supplies: toSupplies(b.Supplies),
	}
}

func toSupplies(list []snmp.Supply) []supply {
	out := make([]supply, 0, len(list))
	for _, s := range list {
		out = append(out, supply{
			Description: s.Description, Class: s.Class, Color: s.Color, Percent: s.Pct, Status: s.Status,
			LevelRaw: s.LevelRaw, MaxCapacity: s.MaxCapacity, Unit: s.Unit,
		})
	}
	return out
}

func toVendorCounters(v snmp.VendorCounters, supported bool) vendorCounters {
	return vendorCounters{
		Supported: supported, Total: v.Total, Mono: v.Mono, Color: v.Color, Print: v.Print, Copy: v.Copy, Scan: v.Scan, Fax: v.Fax,
		ScanSource: v.ScanSource, Serial: v.Serial, Model: v.Model, TotalIncludesUnsplitPages: v.TotalIncludesUnsplitPages,
		TotalIsMarkerLife: v.TotalIsMarkerLife, SplitWithheld: v.SplitWithheld, ColorWithheld: v.ColorWithheld,
		TotalWithheld: v.TotalWithheld, HasSplit: v.HasSplit(), SplitReported: v.SplitReported(), ColorObserved: v.ColorObserved(),
	}
}

func toStatus(s snmp.Status) status {
	faults := make([]fault, 0, len(s.VendorFaults))
	for _, f := range s.VendorFaults {
		faults = append(faults, fault{Key: f.Key, Description: f.Description})
	}
	return status{
		PrinterStatus: s.PrinterStatus, ErrorBits: s.ErrorBits, PageTotal: s.PageTotal,
		DetectedErrorStateAvailable: s.DetectedErrorStateAvailable, ConsoleText: s.ConsoleText, Alerts: toAlerts(s.Alerts),
		AlertsComplete: s.AlertsOK, AlertsAvailable: s.AlertsAvailable, ConsoleAvailable: s.ConsoleAvailable,
		VendorErrorsAvailable: s.VendorErrorsAvailable, VendorFaults: faults,
	}
}

func toAlerts(list []snmp.Alert) []alert {
	out := make([]alert, 0, len(list))
	for _, a := range list {
		out = append(out, alert{Index: a.Index, Severity: a.Severity, Training: a.Training, Group: a.Group, Code: a.Code, Description: a.Description})
	}
	return out
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
