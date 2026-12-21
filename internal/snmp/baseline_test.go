package snmp

import (
	"errors"
	"testing"
)

type fakeSession struct {
	scalars map[string]PDU
	walks   map[string][]PDU
}

func (f *fakeSession) Get(oids []string) ([]PDU, error) {
	var out []PDU
	for _, o := range oids {
		if p, ok := f.scalars[o]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *fakeSession) Walk(root string) ([]PDU, error) { return f.walks[root], nil }
func (f *fakeSession) Close() error                    { return nil }

func supplyOID(col, idx string) string { return prtMarkerSuppliesEntry + "." + col + "." + idx }

func kyoceraFixture() *fakeSession {
	return &fakeSession{
		scalars: map[string]PDU{
			OIDSysDescr:                    StrPDU(OIDSysDescr, "KYOCERA TASKalfa 3253ci"),
			OIDSysObjectID:                 StrPDU(OIDSysObjectID, "1.3.6.1.4.1.1347.41"),
			OIDSysUpTime:                   IntPDU(OIDSysUpTime, 1234500),
			OIDHrDeviceDescr:               StrPDU(OIDHrDeviceDescr, "TASKalfa 3253ci"),
			OIDHrPrinterStatus:             IntPDU(OIDHrPrinterStatus, 3),
			OIDHrPrinterDetectedErrorState: BytesPDU(OIDHrPrinterDetectedErrorState, []byte{0x20}),
			OIDPrtGeneralSerialNumber:      StrPDU(OIDPrtGeneralSerialNumber, "ABC123XYZ"),
			OIDPrtMarkerLifeCount:          IntPDU(OIDPrtMarkerLifeCount, 1500000),
			OIDPrtMarkerCounterUnit:        IntPDU(OIDPrtMarkerCounterUnit, 7),
		},
		walks: map[string][]PDU{
			prtMarkerSuppliesEntry: {
				StrPDU(supplyOID("6", "1.1"), "Black Toner"),
				IntPDU(supplyOID("5", "1.1"), 3),
				IntPDU(supplyOID("9", "1.1"), 80),
				IntPDU(supplyOID("8", "1.1"), 100),
				IntPDU(supplyOID("7", "1.1"), 19),
				StrPDU(supplyOID("6", "1.2"), "Cyan Toner"),
				IntPDU(supplyOID("5", "1.2"), 3),
				IntPDU(supplyOID("9", "1.2"), -3),
				IntPDU(supplyOID("8", "1.2"), 100),
				IntPDU(supplyOID("7", "1.2"), 19),
				StrPDU(supplyOID("6", "1.3"), "Waste Toner Box"),
				IntPDU(supplyOID("5", "1.3"), 4),
				IntPDU(supplyOID("9", "1.3"), 50),
				IntPDU(supplyOID("8", "1.3"), 200),
				IntPDU(supplyOID("7", "1.3"), 8),
			},
		},
	}
}

func TestCollectBaseline(t *testing.T) {
	b, err := CollectBaseline(kyoceraFixture())
	if err != nil {
		t.Fatalf("CollectBaseline: %v", err)
	}
	if b.Manufacturer != "Kyocera" {
		t.Errorf("manufacturer = %q, want Kyocera", b.Manufacturer)
	}
	if b.Model != "TASKalfa 3253ci" {
		t.Errorf("model = %q", b.Model)
	}
	if b.Serial != "ABC123XYZ" {
		t.Errorf("serial = %q", b.Serial)
	}
	if b.TotalCount == nil || *b.TotalCount != 1500000 {
		t.Errorf("total = %v, want 1500000", b.TotalCount)
	}
	if b.CounterUnit != "impressions" {
		t.Errorf("counterUnit = %q", b.CounterUnit)
	}
	if b.UptimeSec == nil || *b.UptimeSec != 12345 {
		t.Errorf("uptime = %v, want 12345", b.UptimeSec)
	}
	if b.PrinterStatus != "idle" {
		t.Errorf("status = %q, want idle", b.PrinterStatus)
	}
	if len(b.ErrorBits) != 1 || b.ErrorBits[0] != "lowToner" {
		t.Errorf("errorBits = %v, want [lowToner]", b.ErrorBits)
	}
	if len(b.Supplies) != 3 {
		t.Fatalf("supplies = %d, want 3", len(b.Supplies))
	}

	black := b.Supplies[0]
	if black.Class != "toner" || black.Color != "Black" || black.Pct == nil || *black.Pct != 80 || black.Status != "ok" {
		t.Errorf("black toner wrong: %+v", black)
	}
	cyan := b.Supplies[1]
	if cyan.Pct != nil || cyan.Status != "some" {
		t.Errorf("cyan (someRemaining) should have nil pct + status some, got %+v", cyan)
	}
	waste := b.Supplies[2]
	if waste.Class != "waste" || waste.Pct == nil || *waste.Pct != 25 {
		t.Errorf("waste box wrong: %+v", waste)
	}
}

func TestCollectBaselineMissingOptionalScalars(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{
			OIDSysObjectID:        StrPDU(OIDSysObjectID, "1.3.6.1.4.1.11.2.3.9"),
			OIDPrtMarkerLifeCount: IntPDU(OIDPrtMarkerLifeCount, 42),
		},
		walks: map[string][]PDU{},
	}
	b, err := CollectBaseline(sess)
	if err != nil {
		t.Fatalf("CollectBaseline: %v", err)
	}
	if b.Manufacturer != "HP" || b.TotalCount == nil || *b.TotalCount != 42 {
		t.Fatalf("minimal collect wrong: %+v", b)
	}
	if b.Serial != "" || len(b.Supplies) != 0 {
		t.Fatalf("absent fields should be empty: %+v", b)
	}
	if b.PrinterStatus != "unknown" {
		t.Fatalf("absent status should default to unknown, got %q", b.PrinterStatus)
	}
}

// ADR-0114
type v1FirmwareSession struct {
	fakeSession
	unknown string
}

func (f *v1FirmwareSession) Get(oids []string) ([]PDU, error) {
	for _, oid := range oids {
		if oid == f.unknown {
			return nil, errors.New("noSuchName")
		}
	}
	return f.fakeSession.Get(oids)
}

func TestCollectBaselineReadsFirmware(t *testing.T) {
	ricoh := &fakeSession{scalars: map[string]PDU{
		OIDSysObjectID: StrPDU(OIDSysObjectID, "1.3.6.1.4.1.367.1.1"),
		OIDSysDescr:    StrPDU(OIDSysDescr, "RICOH IM C3000 1.07 / RICOH Network Printer C model"),
	}}
	canon := &fakeSession{scalars: map[string]PDU{
		OIDSysObjectID:                 StrPDU(OIDSysObjectID, "1.3.6.1.4.1.1602.4.7"),
		OIDSysDescr:                    StrPDU(OIDSysDescr, "Canon MF460 Series /P"),
		vendorFirmwareOIDs["Canon"][0]: StrPDU(vendorFirmwareOIDs["Canon"][0], " 03.07 \x00"),
		OIDPrtGeneralSerialNumber:      StrPDU(OIDPrtGeneralSerialNumber, "4JS17198"),
	}}
	numeric := &fakeSession{scalars: map[string]PDU{
		OIDSysObjectID:              StrPDU(OIDSysObjectID, "1.3.6.1.4.1.11.2.3.9"),
		vendorFirmwareOIDs["HP"][0]: IntPDU(vendorFirmwareOIDs["HP"][0], 5),
		OIDPrtGeneralSerialNumber:   StrPDU(OIDPrtGeneralSerialNumber, "HP-1"),
	}}
	v1 := &v1FirmwareSession{fakeSession: fakeSession{scalars: map[string]PDU{
		OIDSysObjectID:            StrPDU(OIDSysObjectID, "1.3.6.1.4.1.1602.4.7"),
		OIDSysDescr:               StrPDU(OIDSysDescr, "Canon MF460 Series /P"),
		OIDPrtGeneralSerialNumber: StrPDU(OIDPrtGeneralSerialNumber, "4JS17198"),
	}}, unknown: vendorFirmwareOIDs["Canon"][0]}

	hpDatecode := &v1FirmwareSession{fakeSession: fakeSession{scalars: map[string]PDU{
		OIDSysObjectID:              OIDPDU(OIDSysObjectID, ".1.3.6.1.4.1.11.2.3.9.1"),
		vendorFirmwareOIDs["HP"][1]: BytesPDU(vendorFirmwareOIDs["HP"][1], []byte("\x01\x1520141201")),
		OIDPrtGeneralSerialNumber:   StrPDU(OIDPrtGeneralSerialNumber, "CNB1234567"),
	}}, unknown: vendorFirmwareOIDs["HP"][0]}

	kmSession := func(version string) Session {
		return &fakeSession{scalars: map[string]PDU{
			OIDSysObjectID:            OIDPDU(OIDSysObjectID, "1.3.6.1.4.1.18334.1.1.1.2.1.110.2.3"),
			OIDSysDescr:               StrPDU(OIDSysDescr, "KONICA MINOLTA bizhub 364e"),
			kmFirmwareOID:             StrPDU(kmFirmwareOID, version),
			OIDPrtGeneralSerialNumber: StrPDU(OIDPrtGeneralSerialNumber, "A61F021012345"),
		}}
	}

	for _, test := range []struct {
		name, want, serial string
		session            Session
	}{
		{name: "konica minolta interpreter version", session: kmSession("A61F0Y0-3000-GD2-44"),
			want: "A61F0Y0-3000-GD2-44", serial: "A61F021012345"},
		{name: "konica minolta language version is not firmware", session: kmSession("3.0"),
			want: "", serial: "A61F021012345"},
		{name: "ricoh sysDescr version", session: ricoh, want: "1.07"},
		{name: "canon private scalar", session: canon, want: "03.07", serial: "4JS17198"},
		{name: "non-text value", session: numeric, want: "", serial: "HP-1"},
		{name: "v1 agent rejects the private OID", session: v1, want: "", serial: "4JS17198"},
		{name: "hp datecode fallback", session: hpDatecode, want: "20141201", serial: "CNB1234567"},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, err := CollectBaselineScalars(test.session)
			if err != nil {
				t.Fatalf("CollectBaselineScalars: %v", err)
			}
			if b.Firmware != test.want || b.Serial != test.serial {
				t.Fatalf("firmware, serial = %q, %q; want %q, %q", b.Firmware, b.Serial, test.want, test.serial)
			}
		})
	}
}

func TestCollectCountersRejectsValueOutsideCounter32Range(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{OIDPrtMarkerLifeCount: IntPDU(OIDPrtMarkerLifeCount, 1<<32)},
		walks:   map[string][]PDU{},
	}
	got, err := CollectCounters(sess)
	if err != nil {
		t.Fatalf("CollectCounters() error = %v", err)
	}
	if got.Total != nil || got.TotalWrapBits != 0 {
		t.Fatalf("out-of-range Counter32 accepted: %+v", got)
	}
}

func TestCollectCountersResolvesNonDefaultMarkerIndex(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{OIDSysUpTime: IntPDU(OIDSysUpTime, 500)},
		walks: map[string][]PDU{
			OIDPrtMarkerLifeCountColumn:   {IntPDU(OIDPrtMarkerLifeCountColumn+".7.2", 98765)},
			OIDPrtMarkerCounterUnitColumn: {IntPDU(OIDPrtMarkerCounterUnitColumn+".7.2", 7)},
		},
	}

	counters, err := CollectCounters(sess)

	if err != nil || counters.Total == nil || *counters.Total != 98765 || counters.TotalUnit != CounterUnitImpressions {
		t.Fatalf("CollectCounters() = %+v, %v; want dynamic marker total", counters, err)
	}
}

func TestCollectCountersPreservesSheetUnitWithoutConversion(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		OIDPrtMarkerLifeCount:   IntPDU(OIDPrtMarkerLifeCount, 500),
		OIDPrtMarkerCounterUnit: IntPDU(OIDPrtMarkerCounterUnit, 8),
	}}

	counters, err := CollectCounters(sess)

	if err != nil || counters.Total == nil || *counters.Total != 500 || counters.TotalUnit != CounterUnitSheets {
		t.Fatalf("CollectCounters() = %+v, %v; sheet total must remain raw", counters, err)
	}
}

func TestCollectStatusPublishesPageTotalOnlyForImpressions(t *testing.T) {
	for _, test := range []struct {
		name      string
		unit      int64
		wantTotal bool
	}{
		{name: "impressions", unit: 7, wantTotal: true},
		{name: "sheets", unit: 8, wantTotal: false},
		{name: "unsupported unit", unit: 4, wantTotal: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sess := &fakeSession{scalars: map[string]PDU{
				OIDPrtMarkerLifeCount:   IntPDU(OIDPrtMarkerLifeCount, 500),
				OIDPrtMarkerCounterUnit: IntPDU(OIDPrtMarkerCounterUnit, test.unit),
			}}
			status, err := CollectStatus(sess)
			if err != nil {
				t.Fatalf("CollectStatus() error = %v", err)
			}
			if (status.PageTotal != nil) != test.wantTotal {
				t.Fatalf("PageTotal = %v, want present=%t", status.PageTotal, test.wantTotal)
			}
		})
	}
}

func TestCollectMarkerLifeCountRejectsAmbiguousRows(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		OIDPrtMarkerLifeCountColumn: {
			IntPDU(OIDPrtMarkerLifeCountColumn+".7.1", 100),
			IntPDU(OIDPrtMarkerLifeCountColumn+".7.2", 200),
		},
	}}

	if total, err := CollectMarkerLifeCount(sess); err == nil || total != nil {
		t.Fatalf("CollectMarkerLifeCount() = %v, %v; ambiguous rows must fail closed", total, err)
	}
}

func TestCollectStandardSerialResolvesOnlyUnambiguousRows(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		OIDPrtGeneralSerialNumberColumn: {
			StrPDU(OIDPrtGeneralSerialNumberColumn+".7", "SERIAL-7"),
		},
	}}
	if serial := CollectStandardSerial(sess); serial != "SERIAL-7" {
		t.Fatalf("CollectStandardSerial() = %q, want SERIAL-7", serial)
	}
	sess.walks[OIDPrtGeneralSerialNumberColumn] = append(
		sess.walks[OIDPrtGeneralSerialNumberColumn],
		StrPDU(OIDPrtGeneralSerialNumberColumn+".8", "OTHER-SERIAL"),
	)
	if serial := CollectStandardSerial(sess); serial != "" {
		t.Fatalf("conflicting standard serial rows resolved as %q", serial)
	}
}

func TestCollectBaselineRejectsAmbiguousSerialText(t *testing.T) {
	session := &fakeSession{scalars: map[string]PDU{
		OIDSysObjectID:            StrPDU(OIDSysObjectID, "1.3.6.1.4.1.55555.1"),
		OIDPrtGeneralSerialNumber: StrPDU(OIDPrtGeneralSerialNumber, "ABC\x00DEF"),
	}}

	baseline, err := CollectBaselineScalars(session)

	if err != nil || baseline.Serial != "" {
		t.Fatalf("CollectBaselineScalars() = %+v, %v; ambiguous serial must be unavailable", baseline, err)
	}
}

func TestCollectBaselineScalarsDoesNotWalkOptionalTables(t *testing.T) {
	sess := &walkCountingSession{fakeSession: fakeSession{scalars: map[string]PDU{
		OIDSysObjectID: StrPDU(OIDSysObjectID, "1.3.6.1.4.1.55555.1"),
	}}}

	baseline, err := CollectBaselineScalars(sess)

	if err != nil {
		t.Fatalf("CollectBaselineScalars() error = %v", err)
	}
	if baseline.SysObjectID == "" || sess.walksCalled != 0 {
		t.Fatalf("baseline = %+v, walks = %d; want scalar-only capture", baseline, sess.walksCalled)
	}
}

type walkCountingSession struct {
	fakeSession
	walksCalled int
}

func (s *walkCountingSession) Walk(root string) ([]PDU, error) {
	s.walksCalled++
	return s.fakeSession.Walk(root)
}

func TestCollectCountersRejectsNegativeSentinel(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		OIDPrtMarkerLifeCount: IntPDU(OIDPrtMarkerLifeCount, -1),
	}}
	counters, err := CollectCounters(sess)
	if err != nil {
		t.Fatalf("CollectCounters: %v", err)
	}
	if counters.Total != nil {
		t.Fatalf("negative counter sentinel must be absent, got %d", *counters.Total)
	}
}
