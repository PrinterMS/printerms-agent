// ADR-0111
package snmp

import (
	"errors"
	"strconv"
	"testing"
)

func wantInt(t *testing.T, got *int64, want int64, label string) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %d", label, got, want)
	}
}

func TestCollectRicohCounters(t *testing.T) {
	typeCol := ricohRoot + ".2.19.5.1.2"
	valueCol := ricohRoot + ".2.19.5.1.9"
	sess := &fakeSession{
		scalars: map[string]PDU{
			ricohRoot + ".2.19.1.0": IntPDU(ricohRoot+".2.19.1.0", 500000),
			ricohRoot + ".2.19.2.0": IntPDU(ricohRoot+".2.19.2.0", 300000),
			ricohRoot + ".2.19.4.0": IntPDU(ricohRoot+".2.19.4.0", 180000),
			ricohRoot + ".2.1.4.0":  StrPDU(ricohRoot+".2.1.4.0", "RICOH-SN-1"),
			ricohRoot + ".1.1.1.0":  StrPDU(ricohRoot+".1.1.1.0", "IM C3000"),
		},
		walks: map[string][]PDU{
			typeCol: {
				IntPDU(typeCol+".7", 609),
				IntPDU(typeCol+".9", 608),
				IntPDU(typeCol+".26", 874),
				IntPDU(typeCol+".27", 873),
			},
			valueCol: {
				IntPDU(valueCol+".7", 320000),
				IntPDU(valueCol+".9", 180000),
				IntPDU(valueCol+".26", 4000),
				IntPDU(valueCol+".27", 1500),
			},
		},
	}
	vc := collectRicohCounters(sess)
	wantInt(t, vc.Total, 500000, "ricoh total")
	wantInt(t, vc.Mono, 320000, "ricoh mono (type 609)")
	wantInt(t, vc.Color, 180000, "ricoh color (type 608)")
	wantInt(t, vc.Scan, 5500, "ricoh scan (874+873)")
	if vc.Serial != "RICOH-SN-1" || vc.Model != "IM C3000" {
		t.Errorf("ricoh identity wrong: %+v", vc)
	}
	if !vc.HasSplit() {
		t.Error("ricoh should report a split")
	}
}

func ricohSession(total *int64, rows ...[2]int64) *fakeSession {
	typeCol := ricohRoot + ".2.19.5.1.2"
	valueCol := ricohRoot + ".2.19.5.1.9"
	sess := &fakeSession{scalars: map[string]PDU{}, walks: map[string][]PDU{}}
	if total != nil {
		sess.scalars[ricohRoot+".2.19.1.0"] = IntPDU(ricohRoot+".2.19.1.0", *total)
	}
	for i, row := range rows {
		idx := "." + strconv.Itoa(i+1)
		sess.walks[typeCol] = append(sess.walks[typeCol], IntPDU(typeCol+idx, row[0]))
		sess.walks[valueCol] = append(sess.walks[valueCol], IntPDU(valueCol+idx, row[1]))
	}
	return sess
}

func TestRicohBWEngineMonoIsTheEngineTotal(t *testing.T) {
	total := int64(543834)
	vc := collectRicohCounters(ricohSession(&total,
		[2]int64{201, 90192}, [2]int64{301, 14082}, [2]int64{401, 439560},
		[2]int64{811, 90192}, [2]int64{821, 439560}, [2]int64{830, 14082}, [2]int64{874, 104529}, [2]int64{873, 13},
	))
	wantInt(t, vc.Mono, 543834, "ricoh B&W engine mono")
	if vc.Color != nil {
		t.Fatalf("a B&W engine reports no color, got %d", *vc.Color)
	}
	wantInt(t, vc.Scan, 104542, "ricoh scan (874+873)")

	noTotal := collectRicohCounters(ricohSession(nil,
		[2]int64{401, 439560}, [2]int64{811, 90192}, [2]int64{821, 439560}, [2]int64{830, 14082},
	))
	wantInt(t, noTotal.Mono, 543834, "ricoh B&W rows 811+821+830")
}

func TestRicohSPSeriesMonoIsTheEngineTotal(t *testing.T) {
	total := int64(96887)
	vc := collectRicohCounters(ricohSession(&total,
		[2]int64{400, 96887}, [2]int64{401, 80871}, [2]int64{403, 0}, [2]int64{811, 16412}, [2]int64{810, 0},
		[2]int64{830, 0}, [2]int64{200, 16412}, [2]int64{201, 16412}, [2]int64{203, 0},
	))
	wantInt(t, vc.Mono, 96887, "ricoh SP mono")
	wantInt(t, vc.Color, 0, "ricoh SP color (403+203)")
}

func TestRicohColorEngineWithout609SumsBWRows(t *testing.T) {
	total := int64(100369)
	vc := collectRicohCounters(ricohSession(&total,
		[2]int64{403, 35659}, [2]int64{203, 1428}, [2]int64{811, 4077}, [2]int64{821, 58695}, [2]int64{830, 255},
	))
	wantInt(t, vc.Mono, 63027, "ricoh mono (811+821+830)")
	wantInt(t, vc.Color, 37087, "ricoh color (403+203)")
}

func TestRicohNoSplitWhenTypesAbsent(t *testing.T) {
	valueCol := ricohRoot + ".2.19.5.1.9"
	sess := &fakeSession{
		scalars: map[string]PDU{ricohRoot + ".2.19.1.0": IntPDU(ricohRoot+".2.19.1.0", 7)},
		walks: map[string][]PDU{
			ricohRoot + ".2.19.5.1.2": {IntPDU(ricohRoot+".2.19.5.1.2.1", 999)},
			valueCol:                  {IntPDU(valueCol+".1", 12345)},
		},
	}
	vc := collectRicohCounters(sess)
	if vc.Mono != nil || vc.Color != nil || vc.Scan != nil {
		t.Errorf("unknown type codes must not yield a split or scan: %+v", vc)
	}
	if vc.HasSplit() {
		t.Error("HasSplit must be false when no type matched")
	}
}

func TestCollectKyoceraCounters(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{
			kyoceraRoot + ".3.1.2.1.1.1.1":  IntPDU(kyoceraRoot+".3.1.2.1.1.1.1", 100),
			kyoceraRoot + ".3.1.2.1.1.2.1":  IntPDU(kyoceraRoot+".3.1.2.1.1.2.1", 25),
			kyoceraRoot + ".3.1.2.1.1.1.3":  IntPDU(kyoceraRoot+".3.1.2.1.1.1.3", 40),
			kyoceraRoot + ".3.1.2.1.1.2.3":  IntPDU(kyoceraRoot+".3.1.2.1.1.2.3", 10),
			kyoceraScanOID:                  IntPDU(kyoceraScanOID, 6200),
			"1.3.6.1.4.1.1347.43.5.1.1.1.1": StrPDU("1.3.6.1.4.1.1347.43.5.1.1.1.1", "TASKalfa 3253ci"),
			"1.3.6.1.2.1.43.5.1.1.1.1":      IntPDU("1.3.6.1.2.1.43.5.1.1.1.1", 0),
		},
	}
	vc := collectKyoceraCounters(sess)
	wantInt(t, vc.Mono, 125, "kyocera mono (print+copy)")
	wantInt(t, vc.Color, 50, "kyocera color (print+copy)")
	wantInt(t, vc.Scan, 6200, "kyocera scan (46 tree)")
	if vc.Model != "TASKalfa 3253ci" {
		t.Errorf("kyocera model = %q", vc.Model)
	}
}

func TestCollectHPCounters(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{
			hpRoot + ".4.1.2.5.0": IntPDU(hpRoot+".4.1.2.5.0", 90000),
			hpRoot + ".4.1.2.6.0": IntPDU(hpRoot+".4.1.2.6.0", 70000),
			hpRoot + ".4.1.2.7.0": IntPDU(hpRoot+".4.1.2.7.0", 20000),
			hpScanADFOID:          IntPDU(hpScanADFOID, 4500),
			hpScanFlatbedOID:      IntPDU(hpScanFlatbedOID, 500),
			hpRoot + ".1.3.3.0":   StrPDU(hpRoot+".1.3.3.0", "HP-SN-9"),
			hpRoot + ".1.3.2.0":   StrPDU(hpRoot+".1.3.2.0", "Color LaserJet"),
		},
	}
	vc := collectHPCounters(sess)
	wantInt(t, vc.Total, 90000, "hp total")
	wantInt(t, vc.Mono, 70000, "hp mono")
	wantInt(t, vc.Color, 20000, "hp color")
	wantInt(t, vc.Scan, 5000, "hp scan (adf+flatbed)")
	if vc.Serial != "HP-SN-9" {
		t.Errorf("hp serial = %q", vc.Serial)
	}
}

func TestCollectHPCountersFutureSmartScanFallback(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{hpRoot + ".4.1.2.5.0": IntPDU(hpRoot+".4.1.2.5.0", 1000)},
		walks: map[string][]PDU{
			hpScanSimplexCol: {
				IntPDU(hpScanSimplexCol+".9", 300),
				IntPDU(hpScanSimplexCol+".26", 100),
			},
			hpScanDuplexCol: {IntPDU(hpScanDuplexCol+".9", 50)},
		},
	}
	vc := collectHPCounters(sess)
	wantInt(t, vc.Scan, 450, "hp scan (scanned-media-usage sum)")

	noScan := collectHPCounters(&fakeSession{scalars: map[string]PDU{}})
	if noScan.Scan != nil {
		t.Errorf("printer-only HP must have nil scan, got %v", *noScan.Scan)
	}
}

func TestCollectCanonCounters(t *testing.T) {
	valueCol := canonFullValueCol
	sess := &fakeSession{
		walks: map[string][]PDU{
			valueCol: {
				IntPDU(valueCol+".101", 60000),
				IntPDU(valueCol+".108", 45000),
				IntPDU(valueCol+".122", 10000),
				IntPDU(valueCol+".123", 5000),
				IntPDU(valueCol+".501", 12000),
			},
		},
	}
	vc := collectCanonCounters(sess)
	wantInt(t, vc.Total, 60000, "canon total")
	wantInt(t, vc.Mono, 45000, "canon mono")
	wantInt(t, vc.Color, 15000, "canon color (122+123)")
	wantInt(t, vc.Scan, 12000, "canon scan")
}

func TestCanonMonoFallback(t *testing.T) {
	valueCol := canonFullValueCol
	sess := &fakeSession{
		walks: map[string][]PDU{
			valueCol: {
				IntPDU(valueCol+".101", 1000),
				IntPDU(valueCol+".112", 600),
				IntPDU(valueCol+".113", 100),
				IntPDU(valueCol+".122", 300),
			},
		},
	}
	vc := collectCanonCounters(sess)
	wantInt(t, vc.Mono, 700, "canon mono fallback (112+113)")
	wantInt(t, vc.Color, 300, "canon color")
}

func TestCanonSplitNeedsColorPagesAndItsOwnTotal(t *testing.T) {
	col := canonFullValueCol
	read := func(rows ...PDU) VendorCounters {
		return collectCanonCounters(&fakeSession{walks: map[string][]PDU{col: rows}})
	}
	mono := read(IntPDU(col+".101", 94735), IntPDU(col+".108", 94735))
	if mono.SplitReported() || mono.ColorObserved() {
		t.Fatalf("mono engine must report no split, got %+v", mono)
	}
	wantInt(t, mono.Total, 94735, "mono engine total")
	zeroColor := read(IntPDU(col+".101", 500), IntPDU(col+".108", 500), IntPDU(col+".122", 0), IntPDU(col+".123", 0))
	if zeroColor.SplitReported() {
		t.Fatalf("zero color pages must report no split, got %+v", zeroColor)
	}
	short := read(IntPDU(col+".101", 1000), IntPDU(col+".108", 600), IntPDU(col+".122", 300))
	if short.HasSplit() || !short.SplitWithheld || !short.ColorWithheld {
		t.Fatalf("split short of 101 must be withheld as color evidence, got %+v", short)
	}
	noTotal := read(IntPDU(col+".108", 600), IntPDU(col+".122", 300))
	if noTotal.HasSplit() || !noTotal.SplitWithheld {
		t.Fatalf("full-table split without 101 must be withheld, got %+v", noTotal)
	}
}

func canonCapture(full bool) map[string][]PDU {
	const fullCol = "1.3.6.1.4.1.1602.1.11.1.4.1.4"
	const selectedCol = "1.3.6.1.4.1.1602.1.11.1.3.1.4"
	walks := map[string][]PDU{
		fullCol: {},
		selectedCol: {
			IntPDU(selectedCol+".112", 999), IntPDU(selectedCol+".113", 22619),
			IntPDU(selectedCol+".122", 8444), IntPDU(selectedCol+".123", 15347),
			IntPDU(selectedCol+".301", 39684), IntPDU(selectedCol+".501", 5814),
		},
	}
	if full {
		walks[fullCol] = []PDU{
			IntPDU(fullCol+".101", 47409), IntPDU(fullCol+".102", 56852), IntPDU(fullCol+".103", 9443),
			IntPDU(fullCol+".104", 37966), IntPDU(fullCol+".108", 23618), IntPDU(fullCol+".112", 999),
			IntPDU(fullCol+".113", 22619), IntPDU(fullCol+".114", 11443), IntPDU(fullCol+".122", 8444),
			IntPDU(fullCol+".123", 15347), IntPDU(fullCol+".201", 7725), IntPDU(fullCol+".301", 39684),
			IntPDU(fullCol+".401", 8444), IntPDU(fullCol+".402", 15347), IntPDU(fullCol+".501", 5814),
		}
	}
	return walks
}

func TestCanonReadsTheRealCounterTables(t *testing.T) {
	vc := collectCanonCounters(&fakeSession{walks: canonCapture(true)})
	wantInt(t, vc.Total, 47409, "canon total (101) from the full table")
	wantInt(t, vc.Mono, 23618, "canon mono (108) from the full table")
	wantInt(t, vc.Color, 23791, "canon color (122+123) from the full table")
	wantInt(t, vc.Print, 39684, "canon print (301)")
	wantInt(t, vc.Scan, 5814, "canon scan (501)")
	if vc.SplitWithheld {
		t.Fatalf("a split that adds up to 101 must not be withheld, got %+v", vc)
	}

	sel := collectCanonCounters(&fakeSession{walks: canonCapture(false)})
	if sel.Total != nil {
		t.Fatalf("the selected table has no total, got %d", *sel.Total)
	}
	wantInt(t, sel.Mono, 23618, "canon mono (112+113) from the selected table")
	wantInt(t, sel.Color, 23791, "canon color (122+123) from the selected table")
	wantInt(t, sel.Scan, 5814, "canon scan (501) from the selected table")
	if sel.SplitWithheld {
		t.Fatalf("a selected-table split must be reported, got %+v", sel)
	}
}

func TestCanonFullTableFailureReadsNothing(t *testing.T) {
	sess := &walkErrSession{fakeSession: fakeSession{walks: canonCapture(false)}, failRoot: canonFullValueCol}
	if vc := collectCanonCounters(sess); vc.HasSplit() || vc.Total != nil || vc.Scan != nil {
		t.Fatalf("a failed full-table walk must read nothing, got %+v", vc)
	}
}

func TestCollectVendorCountersDispatch(t *testing.T) {
	if _, ok := CollectVendorCounters(&fakeSession{}, "Toshiba"); ok {
		t.Error("Toshiba is total-only (unverified split); expected ok=false")
	}
	for _, mfr := range []string{"HP", "Ricoh", "Kyocera", "Canon", "Konica Minolta", "Xerox", "Lexmark", "Sharp", "Brother", "OKI", "Pantum", "Epson"} {
		if _, ok := CollectVendorCounters(&fakeSession{}, mfr); !ok {
			t.Errorf("%s should have a pack", mfr)
		}
	}
}

func TestCollectVendorCountersWithStrategySupportsVerifiedOEMRebrandAndStandardOverride(t *testing.T) {
	monoPrint := kyoceraRoot + ".3.1.2.1.1.1.1"
	monoCopy := kyoceraRoot + ".3.1.2.1.1.2.1"
	colorPrint := kyoceraRoot + ".3.1.2.1.1.1.3"
	colorCopy := kyoceraRoot + ".3.1.2.1.1.2.3"
	session := &fakeSession{scalars: map[string]PDU{
		monoPrint: IntPDU(monoPrint, 80), monoCopy: IntPDU(monoCopy, 20),
		colorPrint: IntPDU(colorPrint, 30), colorCopy: IntPDU(colorCopy, 10),
	}}

	remapped, supported := CollectVendorCountersWithDefinitions(session, "OEM Printer Co", "builtin:kyocera", nil, nil)
	standardOnly, standardSupported := CollectVendorCountersWithDefinitions(session, "Kyocera", "builtin:standard", nil, nil)

	if !supported || remapped.Mono == nil || *remapped.Mono != 100 || remapped.Color == nil || *remapped.Color != 40 {
		t.Fatalf("remapped counters = %+v, supported %t", remapped, supported)
	}
	if standardSupported || standardOnly != (VendorCounters{}) {
		t.Fatalf("standard override returned %+v, supported %t", standardOnly, standardSupported)
	}
}

func TestCollectKonicaMinoltaCounters(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		kmRoot + ".1.1.0":     IntPDU(kmRoot+".1.1.0", 150),
		kmRoot + ".1.5.0":     IntPDU(kmRoot+".1.5.0", 77),
		kmRoot + ".2.1.5.1.1": IntPDU(kmRoot+".2.1.5.1.1", 10),
		kmRoot + ".2.1.5.1.2": IntPDU(kmRoot+".2.1.5.1.2", 90),
		kmRoot + ".2.1.5.2.1": IntPDU(kmRoot+".2.1.5.2.1", 5),
		kmRoot + ".2.1.5.2.2": IntPDU(kmRoot+".2.1.5.2.2", 45),
	}}
	vc := collectKonicaMinoltaCounters(sess)
	wantInt(t, vc.Total, 150, "km total")
	wantInt(t, vc.Mono, 100, "km mono (copy+print)")
	wantInt(t, vc.Color, 50, "km color (copy+print)")
	wantInt(t, vc.Scan, 77, "km scan (scalar)")
}

func TestCollectKonicaMinoltaCountersC250iCapture(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		kmRoot + ".1.5.0":     IntPDU(kmRoot+".1.5.0", 5653),
		kmRoot + ".2.1.5.1.1": IntPDU(kmRoot+".2.1.5.1.1", 3672),
		kmRoot + ".2.1.5.1.2": IntPDU(kmRoot+".2.1.5.1.2", 22876),
		kmRoot + ".2.1.5.2.1": IntPDU(kmRoot+".2.1.5.2.1", 544),
		kmRoot + ".2.1.5.2.2": IntPDU(kmRoot+".2.1.5.2.2", 6711),
	}}
	vc, supported := CollectVendorCounters(sess, "Konica Minolta")
	if !supported {
		t.Fatal("Konica Minolta pack not selected")
	}
	if vc.Total != nil {
		t.Errorf("km total = %v, want nil (absent in capture)", *vc.Total)
	}
	wantInt(t, vc.Mono, 26548, "km mono (copy+print)")
	wantInt(t, vc.Color, 7255, "km color (copy+print)")
	wantInt(t, vc.Scan, 5653, "km scan")
	if !vc.TotalIncludesUnsplitPages {
		t.Error("km pack must declare that its total includes unsplit pages")
	}
}

func TestCollectKonicaMinoltaScanFallback(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		kmRoot + ".3.1.5.1": IntPDU(kmRoot+".3.1.5.1", 42),
	}}
	vc := collectKonicaMinoltaCounters(sess)
	wantInt(t, vc.Scan, 42, "km scan (scan/fax cell fallback)")

	if noScan := collectKonicaMinoltaCounters(&fakeSession{scalars: map[string]PDU{}}); noScan.Scan != nil {
		t.Errorf("km without scan OIDs must have nil scan, got %v", *noScan.Scan)
	}
}

func TestCollectXeroxCountersFixed(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		xeroxValueCol + ".1.20.33": IntPDU(xeroxValueCol+".1.20.33", 4000),
		xeroxValueCol + ".1.20.34": IntPDU(xeroxValueCol+".1.20.34", 9000),
		xeroxValueCol + ".1.20.1":  IntPDU(xeroxValueCol+".1.20.1", 13000),
	}}
	vc := collectXeroxCounters(sess)
	wantInt(t, vc.Mono, 9000, "xerox mono")
	wantInt(t, vc.Color, 4000, "xerox color")
	wantInt(t, vc.Total, 13000, "xerox total")
}

func TestCollectXeroxCountersLabelResolve(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		xeroxLabelCol: {
			StrPDU(xeroxLabelCol+".1.5.1", "Black Impressions"),
			StrPDU(xeroxLabelCol+".1.5.2", "Color Impressions"),
			StrPDU(xeroxLabelCol+".1.5.3", "Total Impressions"),
		},
		xeroxValueCol: {
			IntPDU(xeroxValueCol+".1.5.1", 700),
			IntPDU(xeroxValueCol+".1.5.2", 300),
			IntPDU(xeroxValueCol+".1.5.3", 1000),
		},
	}}
	vc := collectXeroxCounters(sess)
	wantInt(t, vc.Mono, 700, "xerox mono (label)")
	wantInt(t, vc.Color, 300, "xerox color (label)")
	wantInt(t, vc.Total, 1000, "xerox total (label)")
}

func TestCollectXeroxScanSendMeters(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{
			xeroxValueCol + ".1.20.33": IntPDU(xeroxValueCol+".1.20.33", 4000),
			xeroxValueCol + ".1.20.34": IntPDU(xeroxValueCol+".1.20.34", 9000),
			xeroxValueCol + ".1.20.1":  IntPDU(xeroxValueCol+".1.20.1", 13000),
		},
		walks: map[string][]PDU{
			xeroxLabelCol: {
				StrPDU(xeroxLabelCol+".8.20.11", "C43 - Total Successful Network Scanning Image Transfers"),
				StrPDU(xeroxLabelCol+".8.20.12", "C45 - Total Successful Image Transfers to Email"),
				StrPDU(xeroxLabelCol+".8.20.18", "C44 - Total Successful Internet Fax Image Transfers to Network"),
				StrPDU(xeroxLabelCol+".1.20.20", "C56 - Total Successful Images Received From Server FAX"),
				StrPDU(xeroxLabelCol+".8.20.40", "Images Sent"),
				StrPDU(xeroxLabelCol+".8.30.11", "Network Scanning Images Sent"),
			},
			xeroxValueCol: {
				IntPDU(xeroxValueCol+".8.20.11", 1500),
				IntPDU(xeroxValueCol+".8.20.12", 500),
				IntPDU(xeroxValueCol+".8.20.18", 90),
				IntPDU(xeroxValueCol+".1.20.20", 70),
				IntPDU(xeroxValueCol+".8.20.40", 2090),
				IntPDU(xeroxValueCol+".8.30.11", 40),
			},
		},
	}
	vc := collectXeroxCounters(sess)
	wantInt(t, vc.Mono, 9000, "xerox mono (fixed row)")
	wantInt(t, vc.Scan, 2000, "xerox scan (network + email sends)")
}

func TestXeroxScanNilWithoutSendMeters(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		xeroxLabelCol: {StrPDU(xeroxLabelCol+".1.5.1", "Black Impressions")},
		xeroxValueCol: {IntPDU(xeroxValueCol+".1.5.1", 700)},
	}}
	vc := collectXeroxCounters(sess)
	wantInt(t, vc.Mono, 700, "xerox mono (label)")
	if vc.Scan != nil {
		t.Errorf("xerox without send meters must have nil scan, got %v", *vc.Scan)
	}
}

func TestCollectSharpScanByName(t *testing.T) {
	sess := &fakeSession{
		scalars: map[string]PDU{
			sharpPageCounters + ".61": IntPDU(sharpPageCounters+".61", 8093),
			sharpPageCounters + ".63": IntPDU(sharpPageCounters+".63", 53200),
		},
		walks: map[string][]PDU{
			sharpNameCol: {
				StrPDU(sharpNameCol+".7.4.50", "Scan to E-mail/FTP"),
				StrPDU(sharpNameCol+".7.4.51", "Black & White Scanner Count"),
				StrPDU(sharpNameCol+".7.4.53", "Full Color Scanner Count"),
				StrPDU(sharpNameCol+".8.4.50", "Scan to HDD"),
			},
			sharpValueCol: {
				IntPDU(sharpValueCol+".7.4.50", 3200),
				IntPDU(sharpValueCol+".7.4.51", 3000),
				IntPDU(sharpValueCol+".7.4.53", 200),
				IntPDU(sharpValueCol+".8.4.50", 999),
			},
		},
	}
	vc := collectSharpCounters(sess)
	wantInt(t, vc.Mono, 8093, "sharp mono")
	wantInt(t, vc.Scan, 3200, "sharp scan (Scan to E-mail/FTP row)")
}

func TestCollectSharpScanPerColorFallback(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		sharpNameCol: {
			StrPDU(sharpNameCol+".8.4.51", "Black & White Scanner Count"),
			StrPDU(sharpNameCol+".8.4.53", "Full Color Scanner Count"),
		},
		sharpValueCol: {
			IntPDU(sharpValueCol+".8.4.51", 1100),
			IntPDU(sharpValueCol+".8.4.53", 400),
		},
	}}
	vc := collectSharpCounters(sess)
	wantInt(t, vc.Scan, 1500, "sharp scan (scanner count sum)")

	if noScan := collectSharpCounters(&fakeSession{}); noScan.Scan != nil {
		t.Errorf("sharp without scan rows must have nil scan, got %v", *noScan.Scan)
	}
}

func TestCollectLexmarkCounters(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		lexmarkTypeCol: {
			IntPDU(lexmarkTypeCol+".1", 2), IntPDU(lexmarkTypeCol+".2", 3), IntPDU(lexmarkTypeCol+".3", 4),
		},
		lexmarkValueCol: {
			IntPDU(lexmarkValueCol+".1", 50000), IntPDU(lexmarkValueCol+".2", 35000), IntPDU(lexmarkValueCol+".3", 15000),
		},
		lexmarkScanCol: {IntPDU(lexmarkScanCol+".1", 1200), IntPDU(lexmarkScanCol+".2", 800)},
	}}
	vc := collectLexmarkCounters(sess)
	wantInt(t, vc.Total, 50000, "lexmark total (type 2)")
	wantInt(t, vc.Mono, 35000, "lexmark mono (type 3)")
	wantInt(t, vc.Color, 15000, "lexmark color (type 4)")
	wantInt(t, vc.Scan, 2000, "lexmark scan (sum sides)")
}

func TestCollectLexmarkCountersDerive(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		lexmarkTypeCol: {
			IntPDU(lexmarkTypeCol+".1", 17), IntPDU(lexmarkTypeCol+".2", 33),
			IntPDU(lexmarkTypeCol+".3", 18), IntPDU(lexmarkTypeCol+".4", 34),
		},
		lexmarkValueCol: {
			IntPDU(lexmarkValueCol+".1", 1000), IntPDU(lexmarkValueCol+".2", 200),
			IntPDU(lexmarkValueCol+".3", 300), IntPDU(lexmarkValueCol+".4", 50),
		},
	}}
	vc := collectLexmarkCounters(sess)
	wantInt(t, vc.Mono, 1200, "lexmark mono (17+33)")
	wantInt(t, vc.Color, 350, "lexmark color (18+34)")
}

func TestCollectSharpCounters(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{
		sharpPageCounters + ".61": IntPDU(sharpPageCounters+".61", 8093),
		sharpPageCounters + ".63": IntPDU(sharpPageCounters+".63", 53200),
	}}
	vc := collectSharpCounters(sess)
	wantInt(t, vc.Mono, 8093, "sharp mono")
	wantInt(t, vc.Color, 53200, "sharp color")
	wantInt(t, vc.Total, 61293, "sharp total (derived)")
}

func okiEngineRow(name, count, unit string) *fakeSession {
	row := "1.3.6.1.4.1.2001.1.1.1.1.100.1.1.1"
	return &fakeSession{scalars: map[string]PDU{
		row + ".2.1": StrPDU(row+".2.1", name),
		row + ".3.1": StrPDU(row+".3.1", count),
		row + ".4.1": StrPDU(row+".4.1", "200000"),
		row + ".5.1": StrPDU(row+".5.1", unit),
	}}
}

func TestCollectOKICounters(t *testing.T) {
	vc := collectOKICounters(okiEngineRow("Engine", "26851", "Impressions"))
	wantInt(t, vc.Total, 26851, "oki engine count (DisplayString)")
	if vc.HasSplit() {
		t.Error("oki has no split")
	}
	for _, other := range []*fakeSession{
		okiEngineRow("Fuser", "26851", "Impressions"),
		okiEngineRow("Engine", "26851", "Sheets"),
		okiEngineRow("Engine", "-1", "Impressions"),
	} {
		if vc := collectOKICounters(other); vc.Total != nil {
			t.Errorf("only an engine row in impressions is a total, got %d", *vc.Total)
		}
	}
}

func TestCollectPantumCounters(t *testing.T) {
	sess := &fakeSession{scalars: map[string]PDU{pantumRoot + ".1.1.3.12": IntPDU(pantumRoot+".1.1.3.12", 9000)}}
	vc := collectPantumCounters(sess)
	wantInt(t, vc.Total, 9000, "pantum total")
	if vc.HasSplit() {
		t.Error("pantum ships total only")
	}
	if vc.Serial != "" {
		t.Errorf("no serial OID answered, got %q", vc.Serial)
	}
	if vc.Scan != nil {
		t.Errorf("no scan OID answered, got %d", *vc.Scan)
	}
}

func TestCollectPantumCountersReadsEngineLifeAndMarksMarkerLife(t *testing.T) {
	drum := pantumRoot + ".1.1.3.11"
	sess := &fakeSession{scalars: map[string]PDU{
		OIDPrtMarkerLifeCount:    IntPDU(OIDPrtMarkerLifeCount, 0),
		pantumRoot + ".1.1.3.3":  IntPDU(pantumRoot+".1.1.3.3", 70881),
		pantumRoot + ".1.1.3.12": IntPDU(pantumRoot+".1.1.3.12", 71058),
		pantumRoot + ".6.4.1":    IntPDU(pantumRoot+".6.4.1", 71058),
		drum:                     IntPDU(drum, 11219),
	}}
	vc, supported := CollectVendorCountersWithDefinitions(sess, "Pantum", "builtin:auto", nil, nil)
	if !supported || !vc.TotalIsMarkerLife {
		t.Fatalf("pantum pack must be supported and mark its total as the marker life: %+v", vc)
	}
	wantInt(t, vc.Total, 71058, "pantum total")
	if vc.Scan != nil {
		t.Fatalf("the drum counter must not be read as scan, got %d", *vc.Scan)
	}

	mirror := &fakeSession{scalars: map[string]PDU{pantumRoot + ".6.4.1": IntPDU(pantumRoot+".6.4.1", 4313)}}
	wantInt(t, collectPantumCounters(mirror).Total, 4313, "pantum mirror total")

	stuck := &fakeSession{scalars: map[string]PDU{
		pantumRoot + ".1.1.3.12": IntPDU(pantumRoot+".1.1.3.12", 0),
		pantumRoot + ".6.4.1":    IntPDU(pantumRoot+".6.4.1", 4313),
	}}
	wantInt(t, collectPantumCounters(stuck).Total, 4313, "pantum total past a zero engine cell")

	failed, _ := CollectVendorCountersWithDefinitions(&rawResponseSession{getErr: errors.New("timeout")}, "Pantum", "builtin:pantum", nil, nil)
	if !failed.TotalIsMarkerLife || failed.Total != nil {
		t.Fatalf("failed pantum read = %+v", failed)
	}

	if other, _ := CollectVendorCountersWithDefinitions(sess, "OKI", "builtin:oki", nil, nil); other.TotalIsMarkerLife {
		t.Fatal("only the Pantum pack marks its total as the marker life")
	}
}

func TestCollectPantumCountersReadsPrivateSerialAndModel(t *testing.T) {
	counter := pantumRoot + ".1.1.3.12"
	sess := &fakeSession{scalars: map[string]PDU{
		counter:                  IntPDU(counter, 9000),
		pantumRoot + ".1.1.1.5":  StrPDU(pantumRoot+".1.1.1.5", "CH3A000776"),
		pantumRoot + ".6.1.2":    StrPDU(pantumRoot+".6.1.2", "CH3A000776"),
		pantumRoot + ".1.1.1.10": StrPDU(pantumRoot+".1.1.1.10", "M7100DW"),
	}}
	vc := collectPantumCounters(sess)
	wantInt(t, vc.Total, 9000, "pantum total")
	if vc.Serial != "CH3A000776" || vc.Model != "M7100DW" {
		t.Fatalf("pantum identity = %q / %q", vc.Serial, vc.Model)
	}

	fallback := &fakeSession{scalars: map[string]PDU{
		counter:                  IntPDU(counter, 1),
		pantumRoot + ".10.1.1.4": StrPDU(pantumRoot+".10.1.1.4", "CK1A037185 "),
	}}
	if got := collectPantumCounters(fallback).Serial; got != "CK1A037185" {
		t.Fatalf("pantum .10.1.1.4 fallback serial = %q", got)
	}
}

func TestCollectEpsonCounters(t *testing.T) {
	session := func(mono, color, total, unit int64) *fakeSession {
		return &fakeSession{scalars: map[string]PDU{
			epsonMonoPagesOID:       IntPDU(epsonMonoPagesOID, mono),
			epsonColorPagesOID:      IntPDU(epsonColorPagesOID, color),
			OIDPrtMarkerLifeCount:   IntPDU(OIDPrtMarkerLifeCount, total),
			OIDPrtMarkerCounterUnit: IntPDU(OIDPrtMarkerCounterUnit, unit),
		}}
	}
	vc := collectEpsonCounters(session(4079, 215, 4294, 7))
	wantInt(t, vc.Mono, 4079, "epson mono")
	wantInt(t, vc.Color, 215, "epson color")
	if vc.Total != nil || vc.Scan != nil {
		t.Errorf("epson pack reports only the split, got total %v scan %v", vc.Total, vc.Scan)
	}

	for name, sess := range map[string]*fakeSession{
		"cell is a private total": session(4294, 215, 4294, 7),
		"sheet total":             session(4079, 215, 4294, 8),
		"missing standard total":  {scalars: map[string]PDU{epsonMonoPagesOID: IntPDU(epsonMonoPagesOID, 4079), epsonColorPagesOID: IntPDU(epsonColorPagesOID, 215)}},
		"negative sentinel":       session(-1, 215, 4294, 7),
		"no private cells at all": {scalars: map[string]PDU{OIDPrtMarkerLifeCount: IntPDU(OIDPrtMarkerLifeCount, 4294)}},
	} {
		if got := collectEpsonCounters(sess); got.HasSplit() {
			t.Errorf("%s: split = %+v, want none", name, got)
		}
	}
}

func TestCollectBrotherCountersColor(t *testing.T) {
	blob := append(append(append(
		brotherRec(0x01, 700),
		brotherRec(0x02, 300)...),
		brotherRec(0x16, 1000)...),
		0xFF, 0xFF, 0xFF, 0xFF)
	sess := &fakeSession{scalars: map[string]PDU{brInfoCounter: BytesPDU(brInfoCounter, blob)}}
	vc := collectBrotherCounters(sess)
	wantInt(t, vc.Mono, 700, "brother mono (#01)")
	wantInt(t, vc.Color, 300, "brother color (#02)")
	wantInt(t, vc.Total, 1000, "brother total (#16 image)")
	if !vc.HasSplit() {
		t.Error("brother color model should report a split")
	}
}

func TestCollectBrotherCountersMono(t *testing.T) {
	blob := brotherRec(0x00, 45000)
	sess := &fakeSession{scalars: map[string]PDU{brInfoCounter: BytesPDU(brInfoCounter, blob)}}
	vc := collectBrotherCounters(sess)
	wantInt(t, vc.Total, 45000, "brother mono-model total (#00)")
	wantInt(t, vc.Mono, 45000, "brother mono == total")
	if vc.Color != nil {
		t.Error("mono model has no color")
	}
}

func brotherRec(id byte, val uint32) []byte {
	return []byte{id, 0x01, 0x04, byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)}
}

func TestCollectBrotherScanCount(t *testing.T) {
	blob := append(brotherRec(0x00, 45000), 0xFF, 0xFF, 0xFF, 0xFF)
	sess := &fakeSession{
		scalars: map[string]PDU{brInfoCounter: BytesPDU(brInfoCounter, blob)},
		walks: map[string][]PDU{
			brScanCountValCol: {
				IntPDU(brScanCountValCol+".25", 1200),
				IntPDU(brScanCountValCol+".29", 300),
				IntPDU(brScanCountValCol+".33", 500),
			},
		},
	}
	vc := collectBrotherCounters(sess)
	wantInt(t, vc.Scan, 2000, "brother scan (sum of scan places)")

	noScan := collectBrotherCounters(&fakeSession{scalars: map[string]PDU{brInfoCounter: BytesPDU(brInfoCounter, blob)}})
	if noScan.Scan != nil {
		t.Errorf("print-only brother must have nil scan, got %v", *noScan.Scan)
	}
}

func TestVendorSerialOIDs(t *testing.T) {
	if len(VendorSerialOIDs("HP")) != 1 || len(VendorSerialOIDs("Ricoh")) != 1 {
		t.Error("HP/Ricoh should have one vendor serial fallback")
	}
	pantum := VendorSerialOIDs("Pantum")
	if len(pantum) != 3 || pantum[0] != pantumRoot+".1.1.1.5" {
		t.Errorf("Pantum serial fallbacks = %v, want .1.1.1.5 first", pantum)
	}
	pantum[0] = "mutated"
	if VendorSerialOIDs("Pantum")[0] != pantumRoot+".1.1.1.5" {
		t.Error("callers must not be able to mutate the shared Pantum OID list")
	}
	if VendorSerialOIDs("Kyocera") != nil {
		t.Error("Kyocera serial is reliable via the standard OID; no fallback expected")
	}
}

func TestCollectVendorCountersRejectsNegativeSentinels(t *testing.T) {
	totalOID := hpRoot + ".4.1.2.5.0"
	monoOID := hpRoot + ".4.1.2.6.0"
	colorOID := hpRoot + ".4.1.2.7.0"
	sess := &fakeSession{scalars: map[string]PDU{
		totalOID: IntPDU(totalOID, -1),
		monoOID:  IntPDU(monoOID, -2),
		colorOID: IntPDU(colorOID, 42),
	}}
	got, ok := CollectVendorCounters(sess, "HP")
	if !ok {
		t.Fatal("HP vendor pack unexpectedly unsupported")
	}
	if got.Total != nil || got.Mono != nil {
		t.Fatalf("negative sentinels survived sanitization: %+v", got)
	}
	wantInt(t, got.Color, 42, "valid color counter")
}

type walkErrSession struct {
	fakeSession
	failRoot string
}

func (s *walkErrSession) Walk(root string) ([]PDU, error) {
	if root == s.failRoot {
		return nil, errors.New("request timeout")
	}
	return s.fakeSession.Walk(root)
}
