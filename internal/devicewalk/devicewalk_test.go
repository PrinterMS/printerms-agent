package devicewalk

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type fakeDevice struct {
	values  map[string]snmp.PDU
	limited map[string]bool
	walked  []string
}

func (d *fakeDevice) Get([]string) ([]snmp.PDU, error) { return nil, nil }
func (d *fakeDevice) Close() error                     { return nil }
func (d *fakeDevice) Walk(root string) ([]snmp.PDU, error) {
	d.walked = append(d.walked, root)
	var oids []string
	for oid := range d.values {
		if strings.HasPrefix(oid+".", root+".") {
			oids = append(oids, oid)
		}
	}
	sort.Strings(oids)
	out := make([]snmp.PDU, 0, len(oids))
	for _, oid := range oids {
		out = append(out, d.values[oid])
	}
	if d.limited[root] {
		return out, snmp.ErrWalkLimit
	}
	return out, nil
}

func device(pdus ...snmp.PDU) *fakeDevice {
	d := &fakeDevice{values: map[string]snmp.PDU{}, limited: map[string]bool{}}
	for _, pdu := range pdus {
		d.values[pdu.OID] = pdu
	}
	return d
}

func flatten(t *testing.T, d snmp.Session, id Identity) (map[string]string, Stats) {
	t.Helper()
	fixture, stats, err := Walk(context.Background(), d, id, "field-walk-test", time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Walk() error = %v", err)
	}
	out := map[string]string{}
	for _, walk := range fixture.Walks {
		for _, binding := range walk.Bindings {
			switch {
			case binding.Integer != nil:
				out[binding.OID] = "int"
			case binding.String != nil:
				out[binding.OID] = *binding.String
			case binding.BytesHex != nil:
				out[binding.OID] = "hex:" + *binding.BytesHex
			}
		}
	}
	if fixture.Device.Serial != sanitizedSerial || fixture.Evidence.Level != "field" {
		t.Fatalf("fixture identity = %+v / %s", fixture.Device, fixture.Evidence.Level)
	}
	return out, stats
}

func TestWalkRedactsPersonalAndNetworkValues(t *testing.T) {
	d := device(
		snmp.StrPDU("1.3.6.1.2.1.1.1.0", "RICOH IM C3000 1.02 / RICOH Network Printer C model"),
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		snmp.OIDPDU("1.3.6.1.2.1.25.3.2.1.2.1", ".1.3.6.1.2.1.25.3.1.5"),
		snmp.StrPDU("1.3.6.1.2.1.25.3.2.1.3.1", "Gateway 10.0.0.1"),
		snmp.OIDPDU("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1 admin@example.hu"),
		snmp.OIDPDU("1.3.6.1.2.1.25.3.2.1.4.2", "10.20.30.40"),
		snmp.StrPDU("1.3.6.1.2.1.1.4.0", "Kovács Péter"),
		snmp.StrPDU("1.3.6.1.2.1.1.5.0", "konyveles-nyomtato"),
		snmp.StrPDU("1.3.6.1.2.1.1.6.0", "2. emelet, könyvelés"),
		snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.17.1", "G1234567890"),
		snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.12.1", "admin"),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"),
		snmp.IntPDU("1.3.6.1.2.1.43.10.2.1.4.1.1", 48210),
		snmp.StrPDU("1.3.6.1.2.1.43.16.5.1.2.1.1", "Contact it@example.hu"),
		snmp.StrPDU("1.3.6.1.2.1.43.14.1.1.9.1.1", "\\\\fileserver\\queue"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.1", "Send to 192.168.1.20 failed"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.2", "MAC 00:1A:2B:3C:4D:5E"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.3", "smtp.example.com unreachable"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.4", "Call +36 30 123 4567"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.5", "Serial G1234567890 ok"),
		snmp.BytesPDU("1.3.6.1.2.1.43.18.1.1.8.1.6", []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.7", strings.Repeat("x", 80)),
		snmp.StrPDU("1.3.6.1.4.1.367.3.2.1.2.19.1.0", "12345678"),
		snmp.StrPDU("1.3.6.1.4.1.367.3.2.1.1.1.2.0", "1.02"),
		snmp.StrPDU("1.3.6.1.4.1.367.3.2.1.6.1.1.0", "Job: salary.pdf"),
		snmp.StrPDU("1.3.6.1.2.1.4.20.1.1.192.168.1.20", "192.168.1.20"),
	)

	values, stats := flatten(t, d, Identity{
		Manufacturer: "Ricoh", Model: "IM C3000", Firmware: "1.02", Serial: "G1234567890",
		SysObjectID: "1.3.6.1.4.1.367.1.1",
	})

	for _, oid := range []string{"1.3.6.1.2.1.1.4.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.6.0",
		"1.3.6.1.2.1.43.5.1.1.12.1", "1.3.6.1.2.1.43.14.1.1.9.1.1",
		"1.3.6.1.4.1.367.3.2.1.6.1.1.0", "1.3.6.1.2.1.4.20.1.1.192.168.1.20"} {
		if value, ok := values[oid]; ok {
			t.Fatalf("%s must not be recorded, got %q", oid, value)
		}
	}
	want := map[string]string{
		"1.3.6.1.2.1.1.2.0":              "1.3.6.1.4.1.367.1.1",
		"1.3.6.1.2.1.25.3.2.1.2.1":       "1.3.6.1.2.1.25.3.1.5",
		"1.3.6.1.2.1.25.3.2.1.3.1":       "<redacted ipv4 len=16>",
		"1.3.6.1.2.1.25.3.2.1.4.1":       "<redacted email len=24>",
		"1.3.6.1.2.1.25.3.2.1.4.2":       "<redacted ipv4 len=11>",
		"1.3.6.1.2.1.43.5.1.1.17.1":      sanitizedSerial,
		"1.3.6.1.2.1.43.11.1.1.6.1.1":    "Black Toner",
		"1.3.6.1.2.1.43.10.2.1.4.1.1":    "int",
		"1.3.6.1.2.1.43.16.5.1.2.1.1":    "<redacted email len=21>",
		"1.3.6.1.2.1.43.18.1.1.8.1.1":    "<redacted ipv4 len=27>",
		"1.3.6.1.2.1.43.18.1.1.8.1.2":    "<redacted mac len=21>",
		"1.3.6.1.2.1.43.18.1.1.8.1.3":    "<redacted host len=28>",
		"1.3.6.1.2.1.43.18.1.1.8.1.4":    "<redacted phone len=20>",
		"1.3.6.1.2.1.43.18.1.1.8.1.5":    "Serial SANITIZED-1 ok",
		"1.3.6.1.4.1.367.3.2.1.2.19.1.0": "12345678",
		"1.3.6.1.4.1.367.3.2.1.1.1.2.0":  "1.02",
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Fatalf("%s = %q, want %q", oid, got, expected)
		}
	}
	for _, oid := range []string{"1.3.6.1.2.1.43.18.1.1.8.1.6", "1.3.6.1.2.1.43.18.1.1.8.1.7"} {
		if got := values[oid]; !strings.HasPrefix(got, "<bytes len=") {
			t.Fatalf("%s = %q, want keyed digest", oid, got)
		}
	}
	if stats.Dropped != 5 || stats.Bindings == 0 || stats.ProfileVersion != ProfileVersion {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestWalkUsesVendorRootsOnlyForKnownManufacturers(t *testing.T) {
	descr := snmp.StrPDU("1.3.6.1.2.1.1.1.0", "Printer")
	unknown := device(descr, snmp.IntPDU("1.3.6.1.4.1.99999.1.1.0", 7))
	if _, _, err := Walk(context.Background(), unknown, Identity{SysObjectID: "1.3.6.1.4.1.99999.1"}, "field-walk-x", time.Now()); err != nil {
		t.Fatalf("Walk(unknown) error = %v", err)
	}
	for _, root := range unknown.walked {
		if strings.HasPrefix(root, "1.3.6.1.4.1.99999") {
			t.Fatalf("unknown manufacturer private branch walked: %v", unknown.walked)
		}
	}
	toshiba := device(descr)
	if _, _, err := Walk(context.Background(), toshiba, Identity{SysObjectID: "1.3.6.1.4.1.1129.2.3.50"}, "field-walk-t", time.Now()); err != nil {
		t.Fatalf("Walk(toshiba) error = %v", err)
	}
	if last := toshiba.walked[len(toshiba.walked)-1]; last != "1.3.6.1.4.1.1129.2.3.50.1.3.21.6" {
		t.Fatalf("toshiba roots = %v", toshiba.walked)
	}
}

func TestWalkReportsTruncationCancellationAndEmptyDevices(t *testing.T) {
	d := device(snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"))
	d.limited["1.3.6.1.2.1.43"] = true
	fixture, stats, err := Walk(context.Background(), d, Identity{}, "field-walk-trunc", time.Now())
	if err != nil {
		t.Fatalf("Walk() error = %v", err)
	}
	if len(stats.TruncatedRoots) != 1 || !strings.Contains(fixture.Evidence.Notes, "truncated: 1.3.6.1.2.1.43") {
		t.Fatalf("truncation = %+v / %q", stats, fixture.Evidence.Notes)
	}
	if fixture.Device.Manufacturer != "UNKNOWN" {
		t.Fatalf("empty identity = %+v", fixture.Device)
	}

	_, _, err = Walk(context.Background(), device(), Identity{}, "field-walk-empty", time.Now())
	if !errors.Is(err, ErrNothingCollected) {
		t.Fatalf("empty device error = %v, want ErrNothingCollected", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, stats, err = Walk(ctx, d, Identity{}, "field-walk-cancel", time.Now())
	if !errors.Is(err, ErrNothingCollected) || len(stats.TruncatedRoots) != len(standardRoots) {
		t.Fatalf("cancelled walk = %+v, %v", stats, err)
	}
}

func TestWalkReportsEachTruncatedRootOnceInWalkOrder(t *testing.T) {
	d := device()
	for i := 1; i <= maxBindings+5; i++ {
		oid := "1.3.6.1.2.1.43.10.2.1.4.1." + strconv.Itoa(i)
		d.values[oid] = snmp.IntPDU(oid, int64(i))
	}
	d.limited["1.3.6.1.2.1.43"] = true
	fixture, stats, err := Walk(context.Background(), d, Identity{}, "field-walk-cap", time.Now())
	if err != nil {
		t.Fatalf("Walk() error = %v", err)
	}
	want := []string{"1.3.6.1.2.1.43", "1.3.6.1.4.1.2699.1.2"}
	if !slices.Equal(stats.TruncatedRoots, want) {
		t.Fatalf("TruncatedRoots = %v, want %v", stats.TruncatedRoots, want)
	}
	if !strings.Contains(fixture.Evidence.Notes, "truncated: "+strings.Join(want, ",")) {
		t.Fatalf("notes = %q", fixture.Evidence.Notes)
	}
}

func TestDeviceWalksReadTheBoundaryManufacturerBranchesOnly(t *testing.T) {
	ricoh := Roots(".1.3.6.1.4.1.367.1.1")
	want := append(slices.Clone(standardRoots), "1.3.6.1.4.1.367.3.2.1.1", "1.3.6.1.4.1.367.3.2.1.2")
	if !slices.Equal(ricoh, want) {
		t.Fatalf("Ricoh walk roots = %v, want %v", ricoh, want)
	}
	if got := Roots("1.3.6.1.4.1.674.10898.100.2.1"); !slices.Equal(got, standardRoots) {
		t.Fatalf("a manufacturer without a boundary list walks %v; want the standard roots only", got)
	}
	for _, m := range boundary.V1.ManufacturerBranches {
		if got := Roots(boundary.V1.EnterpriseRoot.Append(m.PEN, 1).String()); !slices.Equal(got[len(standardRoots):], boundary.Texts(m.Branches)) {
			t.Errorf("manufacturer %d walks %v; boundary lists %v", m.PEN, got[len(standardRoots):], m.Branches)
		}
	}
	if isVendorBranch("1.3.6.1.4.1.367.3.2.1.6.1") || !isVendorBranch("1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1") {
		t.Fatal("vendor text masking follows the boundary branch list")
	}
}

func TestWalkRedactsHPAndPortMonitorValues(t *testing.T) {
	hp := "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3"
	hpStatus := "1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.8.3"
	ppm := "1.3.6.1.4.1.2699.1.2.1"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.11.2.3.9.1"),
		snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.17.1", "CNB1234567"),
		snmp.BytesPDU(hp+".2.0", []byte("\x01\x15HP LaserJet P2055dn")),
		snmp.BytesPDU(hp+".3.0", []byte("\x01\x15cnb-1234567")),
		snmp.BytesPDU(hp+".5.0", []byte("\x01\x1520141201")),
		snmp.BytesPDU(hp+".10.0", []byte("\x01\x15Kovacs Peter nyomtatoja")),
		snmp.BytesPDU(hp+".12.0", []byte("\x01\x15LELTAR-42")),
		snmp.StrPDU(ppm+".2.1.1.2.1", "konyveles"),
		snmp.StrPDU(ppm+".2.1.1.7.1", "s3cret-community"),
		snmp.StrPDU(ppm+".3.1.1.3.1", "RAW"),
		snmp.StrPDU(ppm+".3.1.1.4.1", "printsrv01:9100"),
		snmp.BytesPDU(hpStatus+".1.1.0", []byte("Sz\xe1ml\xe1l\xf3: G\xe9pi \xf6sszesen")),
		snmp.BytesPDU(hpStatus+".2.1.0", []byte{0xc0, 0xa8, 0x64, 0x64}),
	)

	values, stats := flatten(t, d, Identity{
		Manufacturer: "HP", Model: "HP LaserJet P2055dn", Serial: "CNB1234567",
		SysObjectID: "1.3.6.1.4.1.11.2.3.9.1",
	})

	for _, oid := range []string{hp + ".10.0", hp + ".12.0", ppm + ".2.1.1.2.1", ppm + ".2.1.1.7.1", ppm + ".3.1.1.4.1"} {
		if value, ok := values[oid]; ok {
			t.Fatalf("%s must not be recorded, got %q", oid, value)
		}
	}
	want := map[string]string{
		"1.3.6.1.2.1.1.2.0":         "1.3.6.1.4.1.11.2.3.9.1",
		"1.3.6.1.2.1.43.5.1.1.17.1": sanitizedSerial,
		hp + ".2.0":                 "<redacted text len=19>",
		hp + ".3.0":                 sanitizedSerial,
		hp + ".5.0":                 "20141201",
		ppm + ".3.1.1.3.1":          "RAW",
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Fatalf("%s = %q, want %q", oid, got, expected)
		}
	}
	if got := values[hpStatus+".1.1.0"]; !strings.HasPrefix(got, "<redacted text len=") || strings.Contains(got, "Sz") {
		t.Fatalf("localized vendor text = %q, want a text placeholder", got)
	}
	if got := values[hpStatus+".2.1.0"]; !strings.HasPrefix(got, "<bytes len=4 ") {
		t.Fatalf("packed address = %q, want keyed digest", got)
	}
	if stats.Dropped != 5 {
		t.Fatalf("dropped = %d, want 5", stats.Dropped)
	}
}

func TestProfileVersionIsSix(t *testing.T) {
	if ProfileVersion != 6 {
		t.Fatalf("ProfileVersion = %d, want 6 (boundary deny roots and the shared serial mask)", ProfileVersion)
	}
	_, stats := flatten(t, device(snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner")), Identity{Serial: "G1234567890"})
	if stats.ProfileVersion != 6 {
		t.Fatalf("reported profile version = %d, want 6", stats.ProfileVersion)
	}
}

func TestWalkMasksConsumableSerialsInsideText(t *testing.T) {
	d := device(
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner Cartridge; SN Z999ZZ00012"),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.2", "Cyan Toner"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.1", "SC542 fusing unit"),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.3", "Waste 12345678"),
		snmp.StrPDU("1.3.6.1.2.1.1.1.0", "Xerox VersaLink C405; SN Z999ZZ00013"),
	)
	values, stats := flatten(t, d, Identity{Manufacturer: "Xerox", Model: "VersaLink C405", Serial: "Z999ZZ00099"})
	for oid, want := range map[string]string{
		"1.3.6.1.2.1.43.11.1.1.6.1.1": "Black Toner Cartridge; SN #",
		"1.3.6.1.2.1.43.11.1.1.6.1.2": "Cyan Toner",
		"1.3.6.1.2.1.43.18.1.1.8.1.1": "SC542 fusing unit",
		"1.3.6.1.2.1.43.11.1.1.6.1.3": "Waste #",
		"1.3.6.1.2.1.1.1.0":           "Xerox VersaLink C405; SN Z999ZZ00013",
	} {
		if got := values[oid]; got != want {
			t.Errorf("%s = %q, want %q", oid, got, want)
		}
	}
	if stats.Redacted != 2 {
		t.Fatalf("redacted = %d, want the two masked supply texts", stats.Redacted)
	}
}

func TestWalkDropsEveryBoundaryDenyRootInsideItsRoots(t *testing.T) {
	d := device(
		snmp.StrPDU("1.3.6.1.2.1.25.3.7.1.1.1.1", "/dev/disk0s1"),
		snmp.StrPDU("1.3.6.1.2.1.25.3.8.1.2.1", "/home/user"),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"),
	)
	values, stats := flatten(t, d, Identity{Serial: "Z999ZZ00099"})
	if _, ok := values["1.3.6.1.2.1.25.3.7.1.1.1.1"]; ok || stats.Dropped != 2 {
		t.Fatalf("hrPartition and hrFS rows must be dropped, got %v (dropped %d)", values, stats.Dropped)
	}
}

func TestWalkDropsPrtGeneralPrinterName(t *testing.T) {
	d := device(
		snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.16.1", "Konyveles-Kovacs-Peter"),
		snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.17.1", "G1234567890"),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"),
	)

	values, stats := flatten(t, d, Identity{Manufacturer: "Ricoh", Model: "IM C3000", Serial: "G1234567890"})

	if value, ok := values["1.3.6.1.2.1.43.5.1.1.16.1"]; ok {
		t.Fatalf("prtGeneralPrinterName must not be recorded, got %q", value)
	}
	if got := values["1.3.6.1.2.1.43.5.1.1.17.1"]; got != sanitizedSerial {
		t.Fatalf("serial sibling = %q, want it kept as the placeholder", got)
	}
	if got := values["1.3.6.1.2.1.43.11.1.1.6.1.1"]; got != "Black Toner" {
		t.Fatalf("supply sibling = %q, want it untouched", got)
	}
	if stats.Dropped != 1 {
		t.Fatalf("dropped = %d, want exactly the printer name", stats.Dropped)
	}
	if !dropped("1.3.6.1.2.1.43.5.1.1.16") || !dropped("1.3.6.1.2.1.43.5.1.1.16.1") || dropped("1.3.6.1.2.1.43.5.1.1.160") {
		t.Fatal("dropped() must match the column and its rows, and not the sibling .160")
	}
}

func TestWalkMasksLongVendorFreeText(t *testing.T) {
	ricoh := "1.3.6.1.4.1.367.3.2.1.2"
	longText := "Konyveles iroda masodik emelet"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		snmp.StrPDU(ricoh+".24.1.1.3.1", longText),
		snmp.StrPDU(ricoh+".24.1.1.3.2", "Black Toner Cartridge TN-123"),
	)

	values, stats := flatten(t, d, Identity{Manufacturer: "Ricoh", Model: "IM C3000", Serial: "G1234567890", SysObjectID: "1.3.6.1.4.1.367.1.1"})

	if got := values[ricoh+".24.1.1.3.1"]; got != "<redacted text len=30>" {
		t.Fatalf("long vendor text = %q, want <redacted text len=30>", got)
	}
	if got := values[ricoh+".24.1.1.3.2"]; got != "<redacted text len=28>" {
		t.Fatalf("long vendor text = %q, want <redacted text len=28>", got)
	}
	for _, value := range values {
		if strings.Contains(value, "Konyveles") {
			t.Fatalf("free text leaked into the fixture: %q", value)
		}
	}
	if stats.Redacted < 2 {
		t.Fatalf("redacted = %d, want the masked values counted", stats.Redacted)
	}
}

func TestWalkVendorTextMaskingStartsAt17Bytes(t *testing.T) {
	ricoh := "1.3.6.1.4.1.367.3.2.1.2"
	sixteen := "Abcdefgh Ijklmno"
	seventeen := "Abcdefgh Ijklmnop"
	if len(sixteen) != 16 || len(seventeen) != 17 {
		t.Fatalf("fixture lengths = %d, %d", len(sixteen), len(seventeen))
	}
	d := device(
		snmp.StrPDU(ricoh+".24.1.1.3.1", sixteen),
		snmp.StrPDU(ricoh+".24.1.1.3.2", seventeen),
	)

	values, _ := flatten(t, d, Identity{Manufacturer: "Ricoh", Model: "IM C3000", Serial: "G1234567890", SysObjectID: "1.3.6.1.4.1.367.1.1"})

	if got := values[ricoh+".24.1.1.3.1"]; got != sixteen {
		t.Fatalf("16-byte vendor text = %q, want it kept", got)
	}
	if got := values[ricoh+".24.1.1.3.2"]; got != "<redacted text len=17>" {
		t.Fatalf("17-byte vendor text = %q, want <redacted text len=17>", got)
	}
}

func TestWalkVendorTextMaskingSparesNumbersVersionsHexAndSerials(t *testing.T) {
	ricoh := "1.3.6.1.4.1.367.3.2.1.2"
	numeric := "12345678901234567890"
	versionLike := "V1.02.00.20141201"
	hexText := "0123456789abcdef0123456789abcdef"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		snmp.StrPDU(ricoh+".24.1.1.3.1", numeric),
		snmp.StrPDU(ricoh+".24.1.1.3.2", versionLike),
		snmp.StrPDU(ricoh+".24.1.1.3.3", hexText),
		snmp.StrPDU(ricoh+".1.4.0", "G1234567890-EXTENDED-SERIAL"),
	)

	values, _ := flatten(t, d, Identity{Manufacturer: "Ricoh", Model: "IM C3000", Serial: "G1234567890", SysObjectID: "1.3.6.1.4.1.367.1.1"})

	want := map[string]string{
		ricoh + ".24.1.1.3.1": numeric,
		ricoh + ".24.1.1.3.2": versionLike,
		ricoh + ".24.1.1.3.3": hexText,
		ricoh + ".1.4.0":      sanitizedSerial,
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Errorf("%s = %q, want %q", oid, got, expected)
		}
	}
}

func TestWalkVendorTextMaskingLeavesBrotherPackedValuesAndStandardMIBsAlone(t *testing.T) {
	brother := "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.2435.2.3.9.1"),
		snmp.BytesPDU(brother+".10.0", []byte{0x00, 0x01, 0x04, 0x00, 0x00, 0xaf, 0xc8, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a}),
		snmp.BytesPDU(brother+".8.0", []byte{0x11, 0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13}),
		snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner Cartridge TN-123"),
		snmp.BytesPDU("1.3.6.1.2.1.25.3.5.1.2.1", []byte{0x04, 0x80}),
	)

	values, _ := flatten(t, d, Identity{Manufacturer: "Brother", Model: "Brother ADS-2400N", Serial: "E7X123456", SysObjectID: "1.3.6.1.4.1.2435.2.3.9.1"})

	want := map[string]string{
		brother + ".10.0":             "hex:0001040000afc8ff0102030405060708090a",
		"1.3.6.1.2.1.43.11.1.1.6.1.1": "Black Toner Cartridge TN-123",
		"1.3.6.1.2.1.25.3.5.1.2.1":    "hex:0480",
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Errorf("%s = %q, want %q", oid, got, expected)
		}
	}
	if got := values[brother+".8.0"]; !strings.HasPrefix(got, "hex:") && !strings.HasPrefix(got, "<bytes len=") {
		t.Errorf("%s = %q, want hex or a keyed digest, never text", brother+".8.0", got)
	}
}

func TestMaskVendorTextShapes(t *testing.T) {
	cases := []struct {
		text   string
		masked bool
	}{
		{"Abcdefgh Ijklmno", false},
		{"Abcdefgh Ijklmnop", true},
		{"   12345678901234567", false},
		{"-1234567890123456.5", false},
		{"V1.02.00.20141201", false},
		{"Ver.1.00.000000000", false},
		{"SPL-1.03.07.0000001", false},
		{"1.20.000000000000A", false},
		{"ABCD-2024-000123-01", true},
		{"LELTAR-42.17.000001", true},
		{"0x0123456789ABCDEF01", false},
		{"00 1A 2B 3C 4D 5E 6F", false},
		{"2014-12-01 10:22:33", true},
		{"Számláló: Gépi összesen", true},
		{"Total 1234567890123", true},
		{"1234567890123456789012345", false},
	}
	for _, tc := range cases {
		got, masked := maskVendorText(tc.text)
		if masked != tc.masked {
			t.Errorf("maskVendorText(%q) masked = %v, want %v", tc.text, masked, tc.masked)
			continue
		}
		if masked && got != "<redacted text len="+strconv.Itoa(len(tc.text))+">" {
			t.Errorf("maskVendorText(%q) = %q, want the byte length placeholder", tc.text, got)
		}
	}
}

func TestWalkVendorTextExemptionsStillPassTheTypedRules(t *testing.T) {
	ricoh := "1.3.6.1.4.1.367.3.2.1.2"
	ppm := "1.3.6.1.4.1.2699.1.2.1"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		snmp.StrPDU(ricoh+".24.1.1.3.1", "10.20.30.40.50.60"),
		snmp.StrPDU(ricoh+".24.1.1.3.2", "192.168.100.200"),
		snmp.StrPDU(ricoh+".24.1.1.3.3", "Owner of G1234567890"),
		snmp.StrPDU(ricoh+".24.1.1.3.4", "G1234567890"),
		snmp.StrPDU(ppm+".3.1.1.3.1", "Port name of the queue"),
		snmp.StrPDU("1.3.6.1.2.1.43.18.1.1.8.1.1", "Paper jam in tray two"),
	)

	values, _ := flatten(t, d, Identity{Manufacturer: "Ricoh", Model: "IM C3000", Serial: "G1234567890", SysObjectID: "1.3.6.1.4.1.367.1.1"})

	want := map[string]string{
		ricoh + ".24.1.1.3.1":         "<redacted ipv4 len=17>",
		ricoh + ".24.1.1.3.2":         "<redacted ipv4 len=15>",
		ricoh + ".24.1.1.3.3":         "<redacted text len=20>",
		ricoh + ".24.1.1.3.4":         sanitizedSerial,
		ppm + ".3.1.1.3.1":            "Port name of the queue",
		"1.3.6.1.2.1.43.18.1.1.8.1.1": "Paper jam in tray two",
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Errorf("%s = %q, want %q", oid, got, expected)
		}
	}
}

func TestWalkKeepsTheReportedModelText(t *testing.T) {
	const model = "HP Laser MFP 131 133 135-138"
	d := device(
		snmp.StrPDU("1.3.6.1.2.1.25.3.2.1.3.1", model),
		snmp.StrPDU("1.3.6.1.2.1.25.3.2.1.3.2", model+" call 06 30 123 4567"),
	)

	values, _ := flatten(t, d, Identity{Manufacturer: "HP", Model: model, Serial: "CNB1234567", SysObjectID: "1.3.6.1.4.1.11.2.3.9.1"})

	if got := values["1.3.6.1.2.1.25.3.2.1.3.1"]; got != model {
		t.Fatalf("model text = %q, want %q", got, model)
	}
	if got := values["1.3.6.1.2.1.25.3.2.1.3.2"]; !strings.HasPrefix(got, "<redacted phone") {
		t.Fatalf("model with a phone number = %q, want redacted", got)
	}
}

func TestWalkSkipsRootsAnEnforcingGuardRefuses(t *testing.T) {
	for _, enterprise := range []bool{true, false} {
		d := device(
			snmp.OIDPDU("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.367.1.1"),
			snmp.StrPDU("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"),
			snmp.IntPDU("1.3.6.1.4.1.367.3.2.1.2.19.1.0", 42),
		)
		guard := boundary.NewGuard(d, boundary.Options{
			Mode: boundary.Enforce, EnterpriseSubtree: enterprise,
			Seed: boundary.Identity{SysObjectID: boundary.MustOID("1.3.6.1.4.1.367.1.1"), Printer: true},
		})
		values, stats := flatten(t, guard, Identity{Serial: "Z999ZZ00099", SysObjectID: "1.3.6.1.4.1.367.1.1"})
		_, vendor := values["1.3.6.1.4.1.367.3.2.1.2.19.1.0"]
		if vendor != enterprise || len(stats.FailedRoots) != 0 {
			t.Fatalf("enterprise=%v: vendor value present=%v, failed roots %v, walked %v", enterprise, vendor, stats.FailedRoots, d.walked)
		}
		for _, root := range d.walked {
			if !enterprise && strings.HasPrefix(root, "1.3.6.1.4.1.367.") {
				t.Fatalf("a refused vendor root reached the device: %s", root)
			}
		}
	}
}
