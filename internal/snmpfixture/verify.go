package snmpfixture

import (
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func Verify(fixture Fixture) []error {
	session, err := NewSession(fixture)
	if err != nil {
		return []error{err}
	}
	selection, err := collectorSelection(fixture)
	if err != nil {
		return []error{err}
	}
	baseline, err := snmp.CollectBaseline(session)
	if err != nil {
		return []error{fmt.Errorf("collect baseline: %w", err)}
	}
	var failures []error
	if expected := fixture.Expected.Identity; expected != nil {
		serial, model := baseline.Serial, baseline.Model
		if serial == "" || model == "" {
			vendor, _ := snmp.CollectVendorCountersWithDefinitions(
				session, fixture.Device.Manufacturer, selection.CounterStrategy, selection.ScalarCounter,
				selection.IndexedCounter,
			)
			if serial == "" {
				serial = vendor.Serial
			}
			if model == "" {
				model = vendor.Model
			}
		}
		if serial == "" {
			serial = snmp.CollectDefinedSerial(session, selection.SerialOIDs)
		}
		actual := ExpectedIdentity{Manufacturer: baseline.Manufacturer, Model: model, Serial: serial}
		if actual != *expected {
			failures = append(failures, fmt.Errorf("identity = %+v, want %+v", actual, *expected))
		}
	}
	if expected := fixture.Expected.Counter; expected != nil {
		standard, collectErr := snmp.CollectCounters(session)
		if collectErr != nil {
			failures = append(failures, fmt.Errorf("collect counters: %w", collectErr))
		} else {
			vendor, supported := snmp.CollectVendorCountersWithDefinitions(
				session, fixture.Device.Manufacturer, selection.CounterStrategy, selection.ScalarCounter,
				selection.IndexedCounter,
			)
			total := standard.Total
			if total == nil && supported {
				total = vendor.Total
			}
			actual := ExpectedCounter{Total: total}
			if supported {
				actual.Mono, actual.Color, actual.Scan = vendor.Mono, vendor.Color, vendor.Scan
			}
			if !reflect.DeepEqual(actual, *expected) {
				failures = append(failures, fmt.Errorf("counter = %+v, want %+v", actual, *expected))
			}
		}
	}
	if expected := fixture.Expected.Toner; expected != nil {
		colorMode := snmp.DeviceColorModeUnknown
		if selection.TotalIsMono {
			colorMode = snmp.DeviceColorModeMonochromeCertified
		}
		supplies, _, collectErr := snmp.CollectSuppliesWithDefinitionsAndColorMode(
			session, fixture.Device.Manufacturer, selection.TonerStrategy, selection.ScalarToners,
			selection.IndexedToner, colorMode,
		)
		if collectErr != nil {
			failures = append(failures, fmt.Errorf("collect toner: %w", collectErr))
		} else {
			actual := make([]ExpectedSupply, 0, len(supplies))
			for _, supply := range supplies {
				if supply.Class == "toner" {
					actual = append(actual, ExpectedSupply{Description: supply.Description, Color: supply.Color, Pct: supply.Pct, Status: supply.Status})
				}
			}
			sortSupplies(actual)
			wanted := append([]ExpectedSupply(nil), expected.Supplies...)
			sortSupplies(wanted)
			if !reflect.DeepEqual(actual, wanted) {
				failures = append(failures, fmt.Errorf("toner = %+v, want %+v", actual, wanted))
			}
		}
	}
	if expected := fixture.Expected.Errors; expected != nil {
		status, collectErr := snmp.CollectStatusWithDefinitions(
			session, selection.ErrorStrategy, selection.ScalarErrors, selection.IndexedError,
		)
		if collectErr != nil {
			failures = append(failures, fmt.Errorf("collect errors: %w", collectErr))
		} else {
			alerts := make([]ExpectedAlert, 0, len(status.Alerts))
			for _, alert := range status.Alerts {
				alerts = append(alerts, ExpectedAlert(alert))
			}
			var vendorFaults []ExpectedVendorFault
			for _, fault := range status.VendorFaults {
				vendorFaults = append(vendorFaults, ExpectedVendorFault(fault))
			}
			sortVendorFaults(vendorFaults)
			wanted := *expected
			wanted.VendorFaults = append([]ExpectedVendorFault(nil), expected.VendorFaults...)
			sortVendorFaults(wanted.VendorFaults)
			actual := ExpectedErrors{
				Phase: expected.Phase, PrinterStatus: status.PrinterStatus, ErrorBits: append([]string{}, status.ErrorBits...),
				Alerts: alerts, VendorFaults: vendorFaults, ConsoleText: status.ConsoleText,
			}
			if !reflect.DeepEqual(actual, wanted) {
				failures = append(failures, fmt.Errorf("errors = %+v, want %+v", actual, wanted))
			}
		}
	}
	return failures
}

func collectorSelection(fixture Fixture) (modeldefs.Selection, error) {
	if fixture.Definition == nil {
		return modeldefs.Selection{
			CounterStrategy: "builtin:auto", TonerStrategy: "builtin:auto", ErrorStrategy: "builtin:standard",
		}, nil
	}
	resolved, matched, err := modeldefs.ResolveDefinition(*fixture.Definition, fixture.modelIdentity())
	if err != nil {
		return modeldefs.Selection{}, fmt.Errorf("resolve fixture definition: %w", err)
	}
	if !matched {
		return modeldefs.Selection{}, errors.New("fixture definition does not match device identity")
	}
	return resolved, nil
}

func sortSupplies(supplies []ExpectedSupply) {
	sort.Slice(supplies, func(i, j int) bool {
		left := supplies[i].Color + "\x00" + supplies[i].Description
		right := supplies[j].Color + "\x00" + supplies[j].Description
		return left < right
	})
}

func sortVendorFaults(faults []ExpectedVendorFault) {
	sort.Slice(faults, func(i, j int) bool { return faults[i].Key < faults[j].Key })
}

func (c ExpectedCounter) String() string {
	return fmt.Sprintf("{Total:%s Mono:%s Color:%s Scan:%s}", valueText(c.Total), valueText(c.Mono), valueText(c.Color), valueText(c.Scan))
}

func (s ExpectedSupply) String() string {
	return fmt.Sprintf("{Description:%s Color:%s Pct:%s Status:%s}", s.Description, s.Color, valueText(s.Pct), s.Status)
}

func valueText[T int16 | int64](value *T) string {
	if value == nil {
		return "<nil>"
	}
	return fmt.Sprint(*value)
}

type Certification struct {
	Manufacturer string
	Model        string
	Firmware     string
	Counter      bool
	Toner        bool
	Errors       bool
}

func (c Certification) Complete() bool { return c.Counter && c.Toner && c.Errors }

func (c Certification) key() string {
	return c.Manufacturer + "\x00" + c.Model + "\x00" + c.Firmware
}

const (
	activeFaultSeen uint8 = 1 << iota
	clearedFaultSeen
)

// ADR-0108
func CertificationMatrix(fixtures []Fixture) ([]Certification, []error) {
	byDevice := make(map[string]*Certification)
	errorPhases := make(map[string]map[string]uint8)
	var failures []error
	for _, fixture := range fixtures {
		if fixture.Evidence.Level != "certified" {
			continue
		}
		if verifyFailures := Verify(fixture); len(verifyFailures) > 0 {
			for _, failure := range verifyFailures {
				failures = append(failures, fmt.Errorf("%s: %w", fixture.ID, failure))
			}
			continue
		}
		device := Certification{Manufacturer: fixture.Device.Manufacturer, Model: fixture.Device.Model, Firmware: fixture.Device.Firmware}
		key := device.key()
		entry := byDevice[key]
		if entry == nil {
			entry = &device
			byDevice[key] = entry
		}
		entry.Counter = entry.Counter || fixture.Expected.Counter != nil
		entry.Toner = entry.Toner || fixture.Expected.Toner != nil
		if fixture.Expected.Errors != nil {
			phases := errorPhases[key]
			if phases == nil {
				phases = make(map[string]uint8)
				errorPhases[key] = phases
			}
			switch fixture.Expected.Errors.Phase {
			case "active":
				phases[fixture.Evidence.ErrorReferenceID] |= activeFaultSeen
			case "cleared":
				phases[fixture.Evidence.ErrorReferenceID] |= clearedFaultSeen
			}
		}
	}
	for key, phases := range errorPhases {
		for _, phaseMask := range phases {
			if phaseMask == activeFaultSeen|clearedFaultSeen {
				byDevice[key].Errors = true
				break
			}
		}
	}
	out := make([]Certification, 0, len(byDevice))
	for _, entry := range byDevice {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out, failures
}
