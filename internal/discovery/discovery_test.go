package discovery

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestHostsExpandsACIDRAndDropsIPv4NetworkAndBroadcast(t *testing.T) {
	got, err := Hosts("192.168.1.0/30")
	if err != nil {
		t.Fatalf("Hosts /30: %v", err)
	}
	if len(got) != 2 || got[0] != "192.168.1.1" || got[1] != "192.168.1.2" {
		t.Fatalf("/30 hosts = %v, want [.1 .2] (network + broadcast dropped)", got)
	}

	if got, _ := Hosts("10.0.0.5/32"); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("/32 = %v, want [10.0.0.5]", got)
	}
	if got, _ := Hosts("10.0.0.9"); len(got) != 1 || got[0] != "10.0.0.9" {
		t.Fatalf("bare IP = %v", got)
	}

	c24, err := Hosts("192.168.0.0/24")
	if err != nil {
		t.Fatalf("/24: %v", err)
	}
	if len(c24) != 254 || c24[0] != "192.168.0.1" || c24[253] != "192.168.0.254" {
		t.Fatalf("/24 expansion wrong: len=%d first=%s last=%s", len(c24), c24[0], c24[len(c24)-1])
	}

	if _, err := Hosts("10.0.0.0/8"); err == nil {
		t.Fatal("an oversized /8 should be rejected")
	}
	if got, err := Hosts("fd00::/126"); err != nil || len(got) != 4 ||
		got[0] != "fd00::" || got[3] != "fd00::3" {
		t.Fatalf("IPv6 /126 = %v, %v; IPv6 has no network/broadcast exclusions", got, err)
	}
	if _, err := Hosts("not-a-cidr"); err == nil {
		t.Fatal("garbage CIDR should error")
	}
}

func TestHostsExpandsAnIPv4MappedPrefixAsItsIPv4Prefix(t *testing.T) {
	mapped, err := Hosts("::ffff:10.0.0.0/120")
	if err != nil {
		t.Fatalf("Hosts mapped /120: %v", err)
	}
	if len(mapped) != 254 || mapped[0] != "10.0.0.1" || mapped[253] != "10.0.0.254" {
		t.Fatalf("mapped /120: len=%d first=%s last=%s, want 254 hosts 10.0.0.1..10.0.0.254",
			len(mapped), mapped[0], mapped[len(mapped)-1])
	}
	for mappedCIDR, ipv4CIDR := range map[string]string{
		"::ffff:192.168.1.0/126": "192.168.1.0/30",
		"::ffff:192.168.1.4/127": "192.168.1.4/31",
		"::ffff:10.0.0.5/128":    "10.0.0.5/32",
	} {
		got, err := Hosts(mappedCIDR)
		want, wantErr := Hosts(ipv4CIDR)
		if err != nil || wantErr != nil || !slices.Equal(got, want) {
			t.Fatalf("Hosts(%q) = %v, %v; want Hosts(%q) = %v, %v", mappedCIDR, got, err, ipv4CIDR, want, wantErr)
		}
	}
	if _, err := Hosts("::ffff:10.0.0.0/104"); err == nil {
		t.Fatal("a mapped prefix as wide as an IPv4 /8 should be rejected")
	}
}

type fakeSession struct {
	sysObjectID  string
	sysDescr     string
	printerOK    bool
	privateOnly  bool
	scalarOnly   bool
	serialBlank  bool
	serial       string
	dynamicIndex bool
}

func (f *fakeSession) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, o := range oids {
		switch o {
		case snmp.OIDSysObjectID:
			out = append(out, snmp.StrPDU(o, f.sysObjectID))
		case snmp.OIDSysDescr:
			description := f.sysDescr
			if description == "" {
				description = "RICOH IM C3000"
			}
			out = append(out, snmp.StrPDU(o, description))
		case snmp.OIDHrDeviceDescr:
			if f.printerOK {
				out = append(out, snmp.StrPDU(o, "Precise Printer Model"))
			}
		case snmp.OIDPrtMarkerLifeCount:
			if f.printerOK {
				out = append(out, snmp.IntPDU(o, 12345))
			}
		case snmp.OIDPrtGeneralSerialNumber:
			if f.printerOK && !f.serialBlank {
				serial := f.serial
				if serial == "" {
					serial = "RICOHSER1"
				}
				out = append(out, snmp.StrPDU(o, serial))
			}
		case "1.3.6.1.4.1.367.3.2.1.2.19.1.0":
			if f.privateOnly {
				out = append(out, snmp.IntPDU(o, 12345))
			}
		case "1.3.6.1.4.1.367.3.2.1.2.1.4.0":
			if f.privateOnly {
				out = append(out, snmp.StrPDU(o, "RICOH-PRIVATE-1"))
			}
		case "1.3.6.1.4.1.55555.1.0":
			if f.scalarOnly {
				out = append(out, snmp.StrPDU(o, "ACME-SCALAR-1"))
			}
		case "1.3.6.1.4.1.55555.2.0":
			if f.scalarOnly {
				out = append(out, snmp.IntPDU(o, 98765))
			}
		}
	}
	return out, nil
}

func (f *fakeSession) Walk(root string) ([]snmp.PDU, error) {
	if !f.dynamicIndex {
		return nil, nil
	}
	switch root {
	case snmp.OIDPrtMarkerLifeCountColumn:
		return []snmp.PDU{snmp.IntPDU(root+".7.2", 43210)}, nil
	case snmp.OIDPrtGeneralSerialNumberColumn:
		return []snmp.PDU{snmp.StrPDU(root+".7", "DYNAMIC-SERIAL-7")}, nil
	default:
		return nil, nil
	}
}

func (f *fakeSession) Close() error { return nil }

type fixedDefinitionResolver struct {
	selection modeldefs.Selection
}

type fixedIdentityResponseSession struct {
	pdus []snmp.PDU
}

func (session *fixedIdentityResponseSession) Get([]string) ([]snmp.PDU, error) {
	return session.pdus, nil
}

func (session *fixedIdentityResponseSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (session *fixedIdentityResponseSession) Close() error                    { return nil }

func (resolver fixedDefinitionResolver) Resolve(modeldefs.Identity) (modeldefs.Selection, bool, error) {
	return resolver.selection, true, nil
}

func TestIdentifyRejectsDuplicateScalarIdentityBindings(t *testing.T) {
	session := &fixedIdentityResponseSession{pdus: []snmp.PDU{
		snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
		snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 123),
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "EXPECTED-SERIAL"),
		snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, "OTHER-SERIAL"),
	}}

	if identity, ok := identify(session, nil); ok {
		t.Fatalf("identify() accepted ambiguous scalar identity: %+v", identity)
	}
}

func TestIdentifyRequiresTypedPrinterMIBProof(t *testing.T) {
	session := &fixedIdentityResponseSession{pdus: []snmp.PDU{
		snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.99999.1"),
		snmp.StrPDU(snmp.OIDPrtMarkerLifeCount, "not-a-counter"),
		snmp.IntPDU(snmp.OIDHrPrinterStatus, 99),
	}}

	if identity, ok := identify(session, nil); ok {
		t.Fatalf("identify() accepted malformed printer proof: %+v", identity)
	}
}

func TestProbeFindsPrinterWithVendorCounterOnly(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", privateOnly: true}, nil
	}
	p := NewProber(dial, []string{"public"}, nil, 0, 0)
	ident, err := p.Probe(context.Background(), "10.0.0.51")
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if ident.Manufacturer != "Ricoh" || ident.Serial != "RICOH-PRIVATE-1" {
		t.Fatalf("private-only identity = %+v", ident)
	}
}

type pantumSession struct{ scalars map[string]snmp.PDU }

func newPantumSession(serialOID, serial string) *pantumSession {
	scalars := map[string]snmp.PDU{
		snmp.OIDSysObjectID:          snmp.StrPDU(snmp.OIDSysObjectID, "1.3.6.1.4.1.40093.1.1"),
		snmp.OIDSysDescr:             snmp.StrPDU(snmp.OIDSysDescr, "Pantum M7100DW"),
		"1.3.6.1.4.1.40093.1.1.3.12": snmp.IntPDU("1.3.6.1.4.1.40093.1.1.3.12", 4321),
	}
	if serialOID != "" {
		scalars[serialOID] = snmp.StrPDU(serialOID, serial)
	}
	return &pantumSession{scalars: scalars}
}

func (s *pantumSession) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, oid := range oids {
		if pdu, ok := s.scalars[oid]; ok {
			out = append(out, pdu)
		}
	}
	return out, nil
}
func (s *pantumSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (s *pantumSession) Close() error                    { return nil }

func TestProbeAdmitsPantumByPrivateSerial(t *testing.T) {
	for _, oid := range []string{
		"1.3.6.1.4.1.40093.1.1.1.5", "1.3.6.1.4.1.40093.6.1.2", "1.3.6.1.4.1.40093.10.1.1.4",
	} {
		dial := func(snmp.Config) (snmp.Session, error) { return newPantumSession(oid, "CH3A000776"), nil }
		ident, err := NewProber(dial, []string{"public"}, nil, 0, 0).Probe(context.Background(), "10.0.0.77")
		if err != nil {
			t.Fatalf("%s: Probe: %v", oid, err)
		}
		if ident.Manufacturer != "Pantum" || ident.Serial != "CH3A000776" {
			t.Fatalf("%s: Pantum identity = %+v", oid, ident)
		}
	}
}

func TestProbeReadsPantumSerialWhenADefinitionRoutesAwayFromThePack(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		session := newPantumSession("1.3.6.1.4.1.40093.1.1.1.5", "CK1A037185")
		session.scalars[snmp.OIDPrtMarkerLifeCount] = snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 4321)
		return session, nil
	}
	prober := NewProber(dial, []string{"public"}, nil, 0, 0)
	prober.SetModelDefinitions(fixedDefinitionResolver{selection: modeldefs.Selection{CounterStrategy: "builtin:standard"}})
	ident, err := prober.Probe(context.Background(), "10.0.0.78")
	if err != nil || ident.Serial != "CK1A037185" {
		t.Fatalf("Pantum under a standard strategy = %+v, %v", ident, err)
	}
}

func TestProbeUsesVerifiedStrategyForOEMPrivateSerialFallback(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.99999.1", sysDescr: "ACME Office 5000", privateOnly: true,
		}, nil
	}
	prober := NewProber(dial, []string{"public"}, nil, 0, 0)
	prober.SetModelDefinitions(fixedDefinitionResolver{selection: modeldefs.Selection{CounterStrategy: "builtin:ricoh"}})

	identity, err := prober.Probe(context.Background(), "10.0.0.52")

	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if identity.Serial != "RICOH-PRIVATE-1" || identity.Manufacturer != "" {
		t.Fatalf("OEM identity = %+v", identity)
	}
}

func TestProbeUsesVerifiedScalarDefinitionForPrinterProofAndSerial(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.55555.9", sysDescr: "ACME Scalar 5000", scalarOnly: true,
		}, nil
	}
	definition := &modeldefs.ScalarCounterDefinition{
		Metrics: []modeldefs.ScalarCounterMetric{{
			Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst,
			ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.2.0"},
		}},
	}
	prober := NewProber(dial, []string{"public"}, nil, 0, 0)
	prober.SetModelDefinitions(fixedDefinitionResolver{selection: modeldefs.Selection{
		CounterStrategy: modeldefs.CounterStrategyScalarV1,
		SerialOIDs:      []string{"1.3.6.1.4.1.55555.1.0"},
		ScalarCounter:   definition,
	}})

	identity, err := prober.Probe(context.Background(), "10.0.0.53")

	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if identity.Serial != "ACME-SCALAR-1" || identity.SysDescr != "ACME Scalar 5000" {
		t.Fatalf("scalar identity = %+v", identity)
	}
}

func TestProbeUsesDefinitionSerialIndependentlyFromCounterStrategy(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.55555.9", sysDescr: "ACME Scalar 5000",
			printerOK: true, serialBlank: true, scalarOnly: true,
		}, nil
	}
	prober := NewProber(dial, []string{"public"}, nil, 0, 0)
	prober.SetModelDefinitions(fixedDefinitionResolver{selection: modeldefs.Selection{
		CounterStrategy: "builtin:standard", SerialOIDs: []string{"1.3.6.1.4.1.55555.1.0"},
	}})

	identity, err := prober.Probe(context.Background(), "10.0.0.54")

	if err != nil || identity.Serial != "ACME-SCALAR-1" {
		t.Fatalf("Probe() identity = %+v, error = %v", identity, err)
	}
}

func TestProbeFindsPrinterAtNonDefaultPrinterMIBIndex(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.99999.7", sysDescr: "ACME Indexed Printer", dynamicIndex: true,
		}, nil
	}
	prober := NewProber(dial, []string{"public"}, nil, 0, 0)

	identity, err := prober.Probe(context.Background(), "10.0.0.57")

	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if identity.Serial != "DYNAMIC-SERIAL-7" || identity.SysObjectID == "" {
		t.Fatalf("dynamic-index identity = %+v", identity)
	}
}

func TestProbeFindsPrinterAndFallsBackVersions(t *testing.T) {
	var dialed []snmp.Version
	dial := func(cfg snmp.Config) (snmp.Session, error) {
		dialed = append(dialed, cfg.Version)
		if cfg.Version == snmp.V1 {
			return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true}, nil
		}
		return nil, errors.New("timeout")
	}
	p := NewProber(dial, []string{"public"}, &snmp.V3Credentials{Username: "u"}, 0, 0)

	ident, err := p.Probe(context.Background(), "10.0.0.50")
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if ident.Manufacturer != "Ricoh" || ident.Serial != "RICOHSER1" || ident.Version != snmp.V1 || ident.Model != "Precise Printer Model" {
		t.Fatalf("identity wrong: %+v", ident)
	}
	if len(dialed) < 3 || dialed[0] != snmp.V3 || dialed[1] != snmp.V2c || dialed[len(dialed)-1] != snmp.V1 {
		t.Fatalf("fallback order wrong: %v", dialed)
	}
}

func TestProbeNormalizesStandardSerialWhitespace(t *testing.T) {
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true, serial: "  SERIAL-TRIMMED  ",
		}, nil
	}, []string{"public"}, nil, 0, 0)

	identity, err := prober.Probe(context.Background(), "10.0.0.55")
	if err != nil || identity.Serial != "SERIAL-TRIMMED" {
		t.Fatalf("Probe() identity = %+v, error = %v", identity, err)
	}
}

func TestProbeRejectsNonPrinter(t *testing.T) {
	dial := func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{sysObjectID: "1.3.6.1.4.1.9.1.1", printerOK: false}, nil
	}
	p := NewProber(dial, []string{"public"}, nil, 0, 0)
	if _, err := p.Probe(context.Background(), "10.0.0.1"); !errors.Is(err, ErrNoPrinter) {
		t.Fatalf("non-printer: want ErrNoPrinter, got %v", err)
	}
}

func TestProbeDiscoversIPPOnlyPrinterByReportedSerial(t *testing.T) {
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return nil, errors.New("SNMP disabled")
	}, []string{"public"}, nil, 0, 0)
	prober.SetIPPTargetDiscovery(func(_ context.Context, target printeripp.Target) (printeripp.Snapshot, error) {
		if target.Host != "10.0.0.60" {
			t.Fatalf("IPP host = %q", target.Host)
		}
		return printeripp.Snapshot{
			Serial: "IPP-ONLY-1", Manufacturer: "KYOCERA", Model: "ECOSYS MA3500cifx",
		}, nil
	})

	identity, err := prober.Probe(context.Background(), "10.0.0.60")
	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if identity.Serial != "IPP-ONLY-1" || identity.Manufacturer != "Kyocera" ||
		identity.Model != "ECOSYS MA3500cifx" || identity.SNMPAvailable ||
		identity.IdentitySource != IdentitySourceIPP {
		t.Fatalf("IPP-only identity = %+v", identity)
	}
}

func TestProbeUsesIPPSerialForSNMPPrinterWhoseSerialOIDIsBlank(t *testing.T) {
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.1347.41", sysDescr: "KYOCERA ECOSYS",
			printerOK: true, serialBlank: true,
		}, nil
	}, []string{"public"}, nil, 0, 0)
	prober.SetIPPTargetDiscovery(func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: "IPP-SERIAL-1", Model: "Fallback model"}, nil
	})

	identity, err := prober.Probe(context.Background(), "10.0.0.61")
	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if identity.Serial != "IPP-SERIAL-1" || !identity.SNMPAvailable ||
		identity.IdentitySource != IdentitySourceIPP || identity.Manufacturer != "Kyocera" ||
		identity.Model != "Precise Printer Model" {
		t.Fatalf("combined identity = %+v", identity)
	}
}

func TestProbeDoesNotContactIPPWhenSNMPAlreadyProvesSerialAndFirmware(t *testing.T) {
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{
			sysObjectID: "1.3.6.1.4.1.367.1.1", sysDescr: "RICOH IM C3000 1.07 / RICOH Network Printer C model",
			printerOK: true,
		}, nil
	}, []string{"public"}, nil, 0, 0)
	prober.SetIPPTargetDiscovery(func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
		t.Fatal("IPP discovery ran despite a complete SNMP identity")
		return printeripp.Snapshot{}, nil
	})

	identity, err := prober.Probe(context.Background(), "10.0.0.62")
	if err != nil || identity.IdentitySource != IdentitySourceSNMP || !identity.SNMPAvailable || identity.Firmware != "1.07" {
		t.Fatalf("SNMP identity = %+v, error = %v", identity, err)
	}
}

func TestProbeReadsMissingFirmwareFromIPPOnlyForTheSamePrinter(t *testing.T) {
	for _, test := range []struct {
		name, ippSerial, want string
	}{
		{name: "same serial", ippSerial: "KM-SER-1", want: "V4.2"},
		{name: "different printer answers IPP", ippSerial: "OTHER", want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := &fakeSession{sysObjectID: "1.3.6.1.4.1.18334.1.1.1.2.1.94", printerOK: true, serial: "KM-SER-1"}
			prober := NewProber(func(snmp.Config) (snmp.Session, error) { return session, nil }, []string{"public"}, nil, 0, 0)
			prober.SetIPPTargetDiscovery(func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
				return printeripp.Snapshot{Serial: test.ippSerial, Firmware: "V4.2"}, nil
			})

			identity, err := prober.Probe(context.Background(), "10.0.0.64")
			if err != nil || identity.IdentitySource != IdentitySourceSNMP || identity.Firmware != test.want {
				t.Fatalf("identity = %+v, error = %v; want firmware %q", identity, err, test.want)
			}
		})
	}
}

func TestProbeRejectsIPPResponseWithoutManufacturerSerial(t *testing.T) {
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return nil, errors.New("SNMP unavailable")
	}, []string{"public"}, nil, 0, 0)
	prober.SetIPPTargetDiscovery(func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Model: "IP address is not identity"}, nil
	})

	if _, err := prober.Probe(context.Background(), "10.0.0.63"); !errors.Is(err, ErrNoPrinter) {
		t.Fatalf("Probe() error = %v, want ErrNoPrinter", err)
	}
}

func TestSweepReturnsOnlyHostsThatProveAPrinter(t *testing.T) {
	dial := func(cfg snmp.Config) (snmp.Session, error) {
		if cfg.Host == "10.0.0.50" {
			return &fakeSession{sysObjectID: "1.3.6.1.4.1.1347.41", printerOK: true}, nil
		}
		return &fakeSession{printerOK: false}, nil
	}
	p := NewProber(dial, []string{"public"}, nil, 0, 0)
	found := p.Sweep(context.Background(), []string{"10.0.0.1", "10.0.0.50", "10.0.0.99"}, 4, 0)
	if len(found) != 1 || found[0].Host != "10.0.0.50" || found[0].Manufacturer != "Kyocera" {
		t.Fatalf("sweep found %+v, want only 10.0.0.50 (Kyocera)", found)
	}
}

func TestProbeTargetRetainsDNSServiceRouteAfterExactSerialProof(t *testing.T) {
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return nil, errors.New("SNMP unavailable")
	}, []string{"public"}, nil, 0, 0)
	target := printeripp.Target{
		Host: "10.0.0.70", ResourcePath: "/ipp/queue", ServerName: "printer.local", Secure: true,
	}
	prober.SetIPPTargetDiscovery(func(_ context.Context, got printeripp.Target) (printeripp.Snapshot, error) {
		if got != target {
			t.Fatalf("DiscoverTarget() target = %+v, want %+v", got, target)
		}
		return printeripp.Snapshot{Serial: "TARGET-SERIAL", Manufacturer: "Xerox", Model: "VersaLink"}, nil
	})

	identity, err := prober.ProbeTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("ProbeTarget() error = %v", err)
	}
	if identity.Serial != "TARGET-SERIAL" || identity.IPPTarget != target ||
		identity.IdentitySource != IdentitySourceIPP {
		t.Fatalf("ProbeTarget() identity = %+v", identity)
	}
}

func TestProbeTargetIPPUSBSkipsSNMPAndRequiresDescriptorSerialAgreement(t *testing.T) {
	target, err := printeripp.NewIPPUSBTarget(
		"127.0.0.1", 60042, "/ipp/print", "USB-SERIAL", "0482&069d",
	)
	if err != nil {
		t.Fatal(err)
	}
	dials := 0
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		dials++
		return nil, errors.New("must not dial SNMP on loopback")
	}, nil, nil, time.Second, 1)
	prober.SetIPPTargetDiscovery(func(_ context.Context, got printeripp.Target) (printeripp.Snapshot, error) {
		if got != target {
			t.Fatalf("IPP target = %+v", got)
		}
		return printeripp.Snapshot{Serial: "USB-SERIAL", Manufacturer: "Kyocera", Model: "ECOSYS"}, nil
	})

	identity, err := prober.ProbeTarget(context.Background(), target)
	if err != nil || identity.Serial != "USB-SERIAL" || identity.SNMPAvailable ||
		identity.IdentitySource != IdentitySourceIPP || identity.IPPTarget != target || dials != 0 {
		t.Fatalf("ProbeTarget() = %+v, %v, SNMP dials=%d", identity, err, dials)
	}

	prober.SetIPPTargetDiscovery(func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: "DIFFERENT"}, nil
	})
	if _, err := prober.ProbeTarget(context.Background(), target); !errors.Is(err, ErrNoPrinter) {
		t.Fatalf("descriptor/IPP serial mismatch error = %v, want ErrNoPrinter", err)
	}
}

func TestProbeTargetRetainsRouteWhenSNMPProvesIdentity(t *testing.T) {
	target := printeripp.Target{Host: "10.0.0.71", ResourcePath: "/ipp/queue"}
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true}, nil
	}, []string{"public"}, nil, 0, 0)
	prober.SetIPPTargetDiscovery(func(_ context.Context, got printeripp.Target) (printeripp.Snapshot, error) {
		if got != target {
			t.Fatalf("DiscoverTarget() target = %+v, want %+v", got, target)
		}
		return printeripp.Snapshot{Serial: "RICOHSER1"}, nil
	})

	identity, err := prober.ProbeTarget(context.Background(), target)
	if err != nil || identity.IPPTarget != target || identity.IdentitySource != IdentitySourceSNMP {
		t.Fatalf("ProbeTarget() identity = %+v, error = %v", identity, err)
	}
}

func TestProbeTargetDiscardsUnverifiedRouteButKeepsSNMPPrinter(t *testing.T) {
	target := printeripp.Target{Host: "10.0.0.73", ResourcePath: "/spoofed"}
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true}, nil
	}, []string{"public"}, nil, 0, 0)
	prober.SetIPPTargetDiscovery(func(context.Context, printeripp.Target) (printeripp.Snapshot, error) {
		return printeripp.Snapshot{Serial: "DIFFERENT-PRINTER"}, nil
	})

	identity, err := prober.ProbeTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("ProbeTarget() error = %v", err)
	}
	if identity.Serial != "RICOHSER1" || identity.IPPTarget.ResourcePath != "" ||
		identity.IPPTarget.Host != target.Host {
		t.Fatalf("ProbeTarget() retained an unverified route: %+v", identity)
	}
}

func TestSweepTargetsStopsDuringPacingDelayWhenCancelled(t *testing.T) {
	var dialed int
	prober := NewProber(func(snmp.Config) (snmp.Session, error) {
		dialed++
		return nil, errors.New("unreachable")
	}, []string{"public"}, nil, 0, 0)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)

	started := time.Now()
	found := prober.SweepTargets(ctx, []printeripp.Target{{Host: "10.0.0.72"}}, 1, time.Second)
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("SweepTargets() cancellation took %s", elapsed)
	}
	if dialed != 0 || len(found) != 0 {
		t.Fatalf("SweepTargets() launched %d dials and returned %+v after cancellation", dialed, found)
	}
}

func candidateVersions(p *Prober, host string) []string {
	var out []string
	for _, c := range p.candidates(host) {
		entry := string(c.Version)
		if c.Community != "" {
			entry += "/" + c.Community
		}
		out = append(out, entry)
	}
	return out
}

func TestCandidatesV3MinimumHasNoCommunityCandidate(t *testing.T) {
	p := NewProber(nil, nil, &snmp.V3Credentials{Username: "u"}, 0, 0)
	p.SetMinVersion(snmp.V3)
	got := candidateVersions(p, "10.0.0.50")
	if !slices.Equal(got, []string{"v3"}) {
		t.Fatalf("candidates = %v, want [v3]", got)
	}
	p = NewProber(nil, []string{"public", "lan"}, &snmp.V3Credentials{Username: "u"}, 0, 0)
	p.SetMinVersion(snmp.V3)
	if got := candidateVersions(p, "10.0.0.50"); !slices.Equal(got, []string{"v3"}) {
		t.Fatalf("candidates with communities = %v, want [v3]", got)
	}
}

func TestCandidatesV3MinimumWithoutCredentialsIsEmpty(t *testing.T) {
	dialed := 0
	p := NewProber(func(snmp.Config) (snmp.Session, error) {
		dialed++
		return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true}, nil
	}, []string{"public"}, nil, 0, 0)
	p.SetMinVersion(snmp.V3)
	if got := candidateVersions(p, "10.0.0.50"); len(got) != 0 {
		t.Fatalf("candidates = %v, want none", got)
	}
	if _, err := p.Probe(context.Background(), "10.0.0.50"); err == nil {
		t.Error("Probe found a device without v3 credentials under min_version v3")
	}
	if dialed != 0 {
		t.Errorf("dialed %d sessions, want 0", dialed)
	}
}

func TestCandidatesV2cMinimumHasNoV1Candidate(t *testing.T) {
	p := NewProber(nil, []string{"a", "b"}, &snmp.V3Credentials{Username: "u"}, 0, 0)
	p.SetMinVersion(snmp.V2c)
	got := candidateVersions(p, "10.0.0.50")
	if !slices.Equal(got, []string{"v3", "v2c/a", "v2c/b"}) {
		t.Fatalf("candidates = %v, want [v3 v2c/a v2c/b]", got)
	}
	p = NewProber(nil, []string{"a"}, nil, 0, 0)
	p.SetMinVersion(snmp.V2c)
	if got := candidateVersions(p, "10.0.0.50"); !slices.Equal(got, []string{"v2c/a"}) {
		t.Fatalf("candidates without v3 = %v, want [v2c/a]", got)
	}
}

func TestCandidatesV1MinimumOrdersV3ThenV2cThenV1(t *testing.T) {
	want := []string{"v3", "v2c/a", "v2c/b", "v1/a", "v1/b"}
	explicit := NewProber(nil, []string{"a", "b"}, &snmp.V3Credentials{Username: "u"}, 0, 0)
	explicit.SetMinVersion(snmp.V1)
	if got := candidateVersions(explicit, "10.0.0.50"); !slices.Equal(got, want) {
		t.Fatalf("v1 candidates = %v, want %v", got, want)
	}
	implicit := NewProber(nil, []string{"a", "b"}, &snmp.V3Credentials{Username: "u"}, 0, 0)
	if got := candidateVersions(implicit, "10.0.0.50"); !slices.Equal(got, want) {
		t.Fatalf("default candidates = %v, want %v", got, want)
	}
}

func TestProbeUnderHigherMinimumNeverDialsV1(t *testing.T) {
	for _, min := range []snmp.Version{snmp.V2c, snmp.V3} {
		var dialed []snmp.Version
		dial := func(cfg snmp.Config) (snmp.Session, error) {
			dialed = append(dialed, cfg.Version)
			if cfg.Version == snmp.V1 {
				return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true}, nil
			}
			return nil, errors.New("timeout")
		}
		p := NewProber(dial, []string{"public"}, &snmp.V3Credentials{Username: "u"}, 0, 0)
		p.SetMinVersion(min)
		if _, err := p.Probe(context.Background(), "10.0.0.50"); err == nil {
			t.Errorf("min %s: a v1-only device was discovered", min)
		}
		for _, v := range dialed {
			if v == snmp.V1 {
				t.Errorf("min %s: dialed v1 (%v)", min, dialed)
			}
			if min == snmp.V3 && v != snmp.V3 {
				t.Errorf("min v3: dialed %s (%v)", v, dialed)
			}
		}
	}
}

func TestProbeSendsNoCredentialBeyondTheOneThatIdentifiesThePrinter(t *testing.T) {
	type attempt struct {
		version   snmp.Version
		community string
	}
	for _, test := range []struct {
		name    string
		answers attempt
		want    []attempt
	}{
		{"v3 identifies", attempt{version: snmp.V3}, []attempt{{version: snmp.V3}}},
		{
			"first v2c community identifies",
			attempt{snmp.V2c, "first"},
			[]attempt{{version: snmp.V3}, {snmp.V2c, "first"}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var mu sync.Mutex
			var dialed []attempt
			prober := NewProber(func(cfg snmp.Config) (snmp.Session, error) {
				current := attempt{cfg.Version, cfg.Community}
				mu.Lock()
				dialed = append(dialed, current)
				mu.Unlock()
				if current != test.answers {
					return nil, errors.New("timeout")
				}
				return &fakeSession{sysObjectID: "1.3.6.1.4.1.367.1.1", printerOK: true}, nil
			}, []string{"first", "second"}, &snmp.V3Credentials{Username: "u"}, 0, 0)

			identity, err := prober.Probe(context.Background(), "10.0.0.51")
			if err != nil || identity.Version != test.answers.version || identity.Community != test.answers.community {
				t.Fatalf("Probe() identity = %+v, error = %v", identity, err)
			}
			if !slices.Equal(dialed, test.want) {
				t.Fatalf("dials = %v, want exactly %v", dialed, test.want)
			}
		})
	}
}
