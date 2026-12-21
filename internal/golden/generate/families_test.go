package generate

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

type printer struct {
	id           string
	manufacturer string
	sysDescr     string
	sysObjectID  string
	model        string
	firmware     string
	pages        int64
	color        bool
	seed         int64
}

func standardPrinter(p printer, notes string) *model {
	serial := "SANITIZED-" + strings.ToUpper(p.id) + "-0001"
	m := newModel(p.id, snmpfixture.Device{Manufacturer: p.manufacturer, Model: p.model, Firmware: p.firmware, Serial: serial}, notes)
	m.text(snmp.OIDSysDescr, p.sysDescr)
	if p.sysObjectID != "" {
		m.objectID(snmp.OIDSysObjectID, p.sysObjectID)
		m.objectID("1.3.6.1.2.1.25.3.2.1.4.1", p.sysObjectID)
	}
	m.integer(snmp.OIDSysUpTime, 8_640_000+p.seed*12_345)
	m.text("1.3.6.1.2.1.1.4.0", "it-desk@example.com")
	m.text("1.3.6.1.2.1.1.5.0", "printer-"+p.id+".corp.example.com")
	m.text("1.3.6.1.2.1.1.6.0", "Floor 2, room 214, +36 1 234 5678")
	m.raw("1.3.6.1.2.1.2.2.1.6.1", []byte{0x00, 0x00, 0x5e, 0x00, 0x53, byte(p.seed)})
	m.objectID("1.3.6.1.2.1.25.3.2.1.2.1", "1.3.6.1.2.1.25.3.1.5")
	m.text(snmp.OIDHrDeviceDescr, p.model)
	m.integer("1.3.6.1.2.1.25.3.2.1.5.1", 2)
	m.integer(snmp.OIDHrPrinterStatus, 3)
	m.raw(snmp.OIDHrPrinterDetectedErrorState, []byte{0x00})
	m.text("1.3.6.1.2.1.25.3.8.1.2.1", "/var/spool/printer")
	m.integer("1.3.6.1.2.1.43.5.1.1.1.1", 12+p.seed)
	m.text("1.3.6.1.2.1.43.5.1.1.12.1", "Service contact: Kovács Péter")
	m.text("1.3.6.1.2.1.43.5.1.1.16.1", "Accounting printer")
	m.text(snmp.OIDPrtGeneralSerialNumber, serial)
	m.integer(snmp.OIDPrtMarkerCounterUnit, 7)
	m.integer(snmp.OIDPrtMarkerLifeCount, p.pages)
	m.text("1.3.6.1.2.1.43.14.1.1.9.1.1", "Port 9100 enabled")
	m.text("1.3.6.1.4.1.2699.1.2.1.2.1.1.2.1", "Accounting printer")
	m.text("1.3.6.1.4.1.2699.1.2.1.2.1.1.3.1", fmt.Sprintf("MFG:%s;MDL:%s;CMD:PCL,PJL,POSTSCRIPT;CLS:PRINTER;DES:%s;", p.manufacturer, p.model, p.model))
	m.integer("1.3.6.1.4.1.2699.1.2.1.2.1.1.4.1", 2)
	m.console("Ready", "Energy Saver mode")
	m.alerts(alertRow{index: 1, severity: 4, training: 4, group: 11, code: 1101, text: "Toner low. Replace soon"})
	level := func(base int64) int64 { return (base + p.seed*7) % 101 }
	if p.color {
		m.integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 4)
		m.integer("1.3.6.1.2.1.43.10.2.1.7.1.1", 0)
		m.colorants("black", "cyan", "magenta", "yellow")
		m.supplies(
			supplyRow{index: 1, colorant: 1, kind: 3, name: "Black Toner", unit: 19, max: 100, level: level(80)},
			supplyRow{index: 2, colorant: 2, kind: 3, name: "Cyan Toner", unit: 19, max: 100, level: level(45)},
			supplyRow{index: 3, colorant: 3, kind: 3, name: "Magenta Toner", unit: 13, max: 3000, level: 750},
			supplyRow{index: 4, colorant: 4, kind: 3, name: "Yellow Toner", unit: 7, max: 12000, level: 1200},
			supplyRow{index: 5, kind: 9, name: "Drum Unit", unit: 7, max: 60000, level: 45000},
			supplyRow{index: 6, kind: 4, name: "Waste Toner Box", unit: 19, max: -2, level: -3},
			supplyRow{index: 7, kind: 15, name: "Fuser Unit", unit: 19, max: 100, level: -2},
		)
	} else {
		m.integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 1)
		m.integer("1.3.6.1.2.1.43.10.2.1.7.1.1", 0)
		m.colorants("black")
		m.supplies(
			supplyRow{index: 1, colorant: 1, kind: 3, name: "Black Toner Cartridge", unit: 19, max: 100, level: level(60)},
			supplyRow{index: 2, kind: 9, name: "Imaging Drum", unit: 7, max: 30000, level: 21000},
		)
	}
	return m
}

func families() []*model {
	ricoh := "1.3.6.1.4.1.367.3.2.1"
	kyocera := "1.3.6.1.4.1.1347"
	hp := "1.3.6.1.4.1.11.2.3.9.4.2.1"
	canon := "1.3.6.1.4.1.1602.1.11.1"
	km := "1.3.6.1.4.1.18334.1.1.1.5.7.2"
	xerox := "1.3.6.1.4.1.253.8.53.13.2.1"
	lexmark := "1.3.6.1.4.1.641.6.4"
	sharp := "1.3.6.1.4.1.2385.1.1.19.2.1"
	brother := "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5"
	oki := "1.3.6.1.4.1.2001.1.1.1.1.100"
	pantum := "1.3.6.1.4.1.40093"
	epson := "1.3.6.1.4.1.1248.1.2.2.27.1.1"

	var out []*model

	r := standardPrinter(printer{id: "ricoh-color", manufacturer: "Ricoh", sysObjectID: "1.3.6.1.4.1.367.1.1", model: "IM C3000", firmware: "1.07",
		sysDescr: "RICOH IM C3000 1.07 / RICOH Network Printer C model / RICOH Network Scanner C model", pages: 245_310, color: true, seed: 1},
		"Ricoh color MFP: total, printer, fax and copy scalars, the typed counter table with color, black and scan rows, and the private toner table with the near-end and some-remaining markers.")
	r.integer(ricoh+".2.19.1.0", 245_310).integer(ricoh+".2.19.2.0", 180_200).integer(ricoh+".2.19.3.0", 1_210).integer(ricoh+".2.19.4.0", 63_900)
	r.text(ricoh+".2.1.4.0", r.device.Serial).text(ricoh+".1.1.1.0", "IM C3000").text(ricoh+".1.1.2.0", "1.07")
	for i, row := range []struct {
		kind  int64
		label string
		value int64
	}{
		{10, "Total", 245_310}, {608, "Color: Total", 98_110}, {609, "Black & White: Total", 147_200},
		{874, "Scanner: Send Color", 4_410}, {873, "Scanner: Send B&W", 9_120}, {401, "Copier: B&W", 51_000},
	} {
		n := fmt.Sprint(i + 1)
		r.integer(ricoh+".2.19.5.1.2."+n, row.kind).text(ricoh+".2.19.5.1.6."+n, row.label).integer(ricoh+".2.19.5.1.9."+n, row.value)
	}
	for i, toner := range []struct {
		name  string
		level int64
	}{{"Black Toner", 70}, {"Cyan", -100}, {"", -3}, {"Yellow Toner", 40}} {
		n := fmt.Sprint(i + 1)
		r.text(ricoh+".2.24.1.1.2."+n, toner.name).integer(ricoh+".2.24.1.1.5."+n, toner.level)
	}
	out = append(out, r)

	rm := r.variant("ricoh-mono", "Ricoh black-and-white engine: no color rows, so the black count comes from the engine total; one counter row type appears twice with different values.")
	rm.device.Model = "IM 2702"
	rm.without(ricoh+".2.19.5", ricoh+".2.24", "1.3.6.1.2.1.43.11.1.1", "1.3.6.1.2.1.43.12").colorants("black")
	rm.text(snmp.OIDSysDescr, "RICOH IM 2702 1.02 / RICOH Network Printer C model").text(snmp.OIDHrDeviceDescr, "IM 2702").text(ricoh+".1.1.1.0", "IM 2702")
	rm.integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 1)
	rm.supplies(supplyRow{index: 1, colorant: 1, kind: 3, name: "Toner", unit: 19, max: 100, level: 35})
	for i, row := range [][2]int64{{401, 61_000}, {874, 2_000}, {874, 2_500}, {201, 9_000}} {
		n := fmt.Sprint(i + 1)
		rm.integer(ricoh+".2.19.5.1.2."+n, row[0]).integer(ricoh+".2.19.5.1.9."+n, row[1])
	}
	rm.integer(ricoh+".2.24.1.1.5.1", 35).text(ricoh+".2.24.1.1.2.1", "Toner Black")
	out = append(out, rm)

	rp := r.variant("ricoh-parts", "Ricoh with black counted in parts (print, copy, fax rows) and color in parts, no combined rows.")
	rp.without(ricoh + ".2.19.5")
	for i, row := range [][2]int64{{811, 40_000}, {821, 30_000}, {830, 1_000}, {403, 20_000}, {203, 8_000}} {
		n := fmt.Sprint(i + 1)
		rp.integer(ricoh+".2.19.5.1.2."+n, row[0]).integer(ricoh+".2.19.5.1.9."+n, row[1])
	}
	out = append(out, rp)

	ra := rp.variant("ricoh-parts-ambiguous", "Ricoh whose black print row appears twice with different counts: the black count is withheld.")
	ra.integer(ricoh+".2.19.5.1.2.6", 811).integer(ricoh+".2.19.5.1.9.6", 40_500)
	out = append(out, ra)

	ru := r.variant("ricoh-unnamed-toners", "Ricoh whose private toner rows have no names: names come from the row number, and a fifth row has no known color.")
	for i, level := range []int64{60, 50, -100, -2, 10} {
		n := fmt.Sprint(i + 1)
		ru.text(ricoh+".2.24.1.1.2."+n, "").integer(ricoh+".2.24.1.1.5."+n, level)
	}
	out = append(out, ru)

	k := standardPrinter(printer{id: "kyocera", manufacturer: "Kyocera", sysObjectID: "1.3.6.1.4.1.1347.41", model: "TASKalfa 2554ci", firmware: "2V4_S000.002.271",
		sysDescr: "KYOCERA Document Solutions Printing System", pages: 312_800, color: true, seed: 2},
		"Kyocera color MFP: print and copy counters split by color, private model and scan counters, firmware from the private tree.")
	k.integer(kyocera+".42.3.1.2.1.1.1.1", 150_000).integer(kyocera+".42.3.1.2.1.1.2.1", 60_000)
	k.integer(kyocera+".42.3.1.2.1.1.1.3", 80_000).integer(kyocera+".42.3.1.2.1.1.2.3", 22_800)
	k.text(kyocera+".43.5.1.1.1.1", "TASKalfa 2554ci").integer(kyocera+".46.10.1.1.5.3", 7_700)
	k.text(kyocera+".43.5.4.1.5.1.1", "2V4_S000.002.271")
	out = append(out, k)

	ta := k.variant("triumph-adler", "A Kyocera engine sold as TA Triumph-Adler with an unregistered enterprise number: the vendor comes from the system description.")
	ta.device.Model = "3262ci"
	ta.objectID(snmp.OIDSysObjectID, "1.3.6.1.4.1.99999.2").objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.99999.2")
	ta.text(snmp.OIDSysDescr, "TA Triumph-Adler 3262ci").text(snmp.OIDHrDeviceDescr, "3262ci")
	out = append(out, ta)

	h := standardPrinter(printer{id: "hp-color", manufacturer: "HP", sysObjectID: "1.3.6.1.4.1.11.2.3.9.1", model: "HP Color LaserJet MFP M480f", firmware: "2409048_052583",
		sysDescr: "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012", pages: 88_120, color: true, seed: 3},
		"HP color MFP: total, black and color counters, serial and model behind the symbol-set prefix, ADF and flatbed scans, binary status blocks and the device ID string.")
	h.integer(hp+".4.1.2.5.0", 88_120).integer(hp+".4.1.2.6.0", 60_020).integer(hp+".4.1.2.7.0", 28_100)
	h.raw(hp+".1.3.3.0", hpText(h.device.Serial)).raw(hp+".1.3.2.0", hpText("HP Color LaserJet MFP M480f"))
	h.integer(hp+".2.2.1.44.0", 3_100).integer(hp+".2.2.1.74.0", 1_450)
	h.raw(hp+".1.3.6.0", hpText("2409048_052583")).raw(hp+".1.3.5.0", hpText("20240904"))
	h.text(hp+".1.3.10.0", "Network administrator: Kovács Péter")
	h.text("1.3.6.1.4.1.11.2.3.9.1.1.7.0", "MFG:HP;MDL:HP Color LaserJet MFP M480f;CMD:PJL,PCL,POSTSCRIPT;")
	for size := 1; size <= 3; size++ {
		n := fmt.Sprint(size)
		h.integer(hp+".1.16.2.1.1."+n, int64(500*size)).integer(hp+".1.16.2.1.3."+n, int64(120*size))
		h.raw(hp+".1.16.2.1.2."+n, []byte{0x01, byte(size), 0x00, 0x7f})
		h.raw(hp+".1.16.2.1.4."+n, []byte{0x02, byte(size)})
		h.raw(hp+".1.16.2.1.5."+n, bytes.Repeat([]byte{0xa0 + byte(size)}, 70))
	}
	h.raw(hp+".1.16.2.2.0", []byte{0xde, 0xad, 0xbe, 0xef})
	out = append(out, h)

	hs := h.variant("hp-scan-by-size", "HP without the ADF and flatbed totals: the scan count is summed from the per-size simplex and duplex tables, and the firmware comes from the second firmware value.")
	hs.without(hp+".2.2.1.44.0", hp+".2.2.1.74.0", hp+".1.3.6.0")
	hs.text(snmp.OIDSysDescr, "HP LaserJet Pro M404dn")
	out = append(out, hs)

	c := standardPrinter(printer{id: "canon", manufacturer: "Canon", sysObjectID: "1.3.6.1.4.1.1602.4.7", model: "Canon iR-ADV C3826", firmware: "Ver 11.03",
		sysDescr: "Canon iR-ADV C3826 /P", pages: 300_000, color: true, seed: 4},
		"Canon color MFP on the shared Canon system object ID: the full counter table where black and color add up to the total.")
	c.text(snmp.OIDHrDeviceDescr, "")
	for _, row := range [][2]int64{{101, 300_000}, {108, 180_000}, {122, 100_000}, {123, 20_000}, {301, 210_000}, {501, 12_400}} {
		c.integer(fmt.Sprintf("%s.4.1.4.%d", canon, row[0]), row[1])
	}
	c.text("1.3.6.1.4.1.1602.1.1.1.4.0", "Ver 11.03")
	out = append(out, c)

	cm := c.variant("canon-withheld", "Canon whose black and color counters do not add up to the total: the split is withheld.")
	cm.integer(canon+".4.1.4.108", 170_000)
	out = append(out, cm)

	cs := c.variant("canon-selected", "Canon answering only the selected counter table, with black in two parts and the alternative color row.")
	cs.without(canon + ".4")
	for _, row := range [][2]int64{{112, 90_000}, {113, 50_000}, {105, 60_000}, {122, 30_000}, {501, 3_000}} {
		cs.integer(fmt.Sprintf("%s.3.1.4.%d.0", canon, row[0]), row[1])
	}
	out = append(out, cs)

	cf := c.variant("canon-alternative-color", "Canon full table where the alternative color row is the one that adds up to the total.")
	cf.without(canon + ".4")
	for _, row := range [][2]int64{{101, 200_000}, {108, 150_000}, {105, 50_000}, {122, 1}} {
		cf.integer(fmt.Sprintf("%s.4.1.4.%d", canon, row[0]), row[1])
	}
	out = append(out, cf)

	cb := c.variant("canon-black-only", "Canon whose color rows read zero: no split is reported and nothing is withheld.")
	cb.integer(canon+".4.1.4.122", 0).integer(canon+".4.1.4.123", 0).integer(canon+".4.1.4.108", 300_000)
	out = append(out, cb)

	kmc := standardPrinter(printer{id: "konica-minolta", manufacturer: "Konica Minolta", sysObjectID: "1.3.6.1.4.1.18334.1.1.1.2.1.70.2.2", model: "bizhub C300i", firmware: "A9ER0Y0-F000-G00-16",
		sysDescr: "KONICA MINOLTA bizhub C300i", pages: 150_400, color: true, seed: 5},
		"Konica Minolta color MFP: machine total, function counters by color, fax-box prints folded into black, scan counters, firmware from the interpreter version.")
	kmc.integer(km+".1.1.0", 150_400).integer(km+".1.5.0", 6_600).integer(km+".3.1.5.1", 7_000).integer(km+".3.1.7.1", 400)
	for colorType := 1; colorType <= 4; colorType++ {
		for function := 1; function <= 2; function++ {
			kmc.integer(fmt.Sprintf("%s.2.1.5.%d.%d", km, colorType, function), int64(10_000*(5-colorType)+1_000*function))
		}
	}
	kmc.text("1.3.6.1.2.1.43.15.1.1.6.1.1", "A9ER0Y0-F000-G00-16")
	out = append(out, kmc)

	kmm := kmc.variant("konica-minolta-mono", "Konica Minolta black-and-white engine proven by its counters: the chromatic toner row the standard table reports is dropped and the scan count falls back to the scan and fax cell.")
	kmm.device.Model = "bizhub 4752"
	kmm.without(km+".2.1.5.2", km+".2.1.5.3", km+".2.1.5.4", km+".1.5.0")
	kmm.text(snmp.OIDSysDescr, "KONICA MINOLTA bizhub 4752").text(snmp.OIDHrDeviceDescr, "bizhub 4752")
	kmm.text("1.3.6.1.2.1.43.15.1.1.6.1.1", "not a firmware")
	kmm.without("1.3.6.1.2.1.43.11.1.1", "1.3.6.1.2.1.43.12", "1.3.6.1.2.1.43.10.2.1.6", "1.3.6.1.2.1.43.10.2.1.7")
	kmm.supplies(
		supplyRow{index: 1, kind: 3, name: "Toner", unit: 19, max: 100, level: 64},
		supplyRow{index: 2, kind: 3, name: "Cyan Toner (unused)", unit: 19, max: 100, level: 100},
	)
	out = append(out, kmm)

	mi := kmc.variant("minolta", "Legacy Minolta enterprise number routed to the Konica Minolta pack.")
	mi.device.Manufacturer, mi.device.Model = "Minolta", "magicolor 4750DN"
	mi.objectID(snmp.OIDSysObjectID, "1.3.6.1.4.1.2590.1.1.1").objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.2590.1.1.1")
	mi.text(snmp.OIDSysDescr, "MINOLTA magicolor 4750DN").text(snmp.OIDHrDeviceDescr, "magicolor 4750DN")
	out = append(out, mi)

	kn := kmc.variant("konica-minolta-no-functions", "Konica Minolta that does not answer its function counters: the color mode comes from the standard tables and the fax-box prints are not folded in.")
	kn.without(km + ".2.1.5")
	out = append(out, kn)

	x := standardPrinter(printer{id: "xerox", manufacturer: "Xerox", sysObjectID: "1.3.6.1.4.1.253.8.62.1.30.2.2", model: "Xerox VersaLink C405", firmware: "60.70.33",
		sysDescr: "Xerox VersaLink C405 MultiFunction Printer; System Software 60.70.33", pages: 77_700, color: true, seed: 6},
		"Xerox color MFP: impression scalars plus the labeled counter table with lifetime and resettable rows, scan-to-mail sends and a fax row that must be ignored.")
	for _, row := range []struct {
		suffix, label string
		value         int64
	}{
		{"1.20.1", "Total Impressions", 77_700}, {"1.20.33", "Color Impressions", 30_100}, {"1.20.34", "Black Impressions", 47_600},
		{"1.20.71", "Scan Images Sent", 2_200}, {"1.20.72", "E-mail Images Sent", 340}, {"1.20.73", "Fax Images Sent", 90},
		{"1.30.34", "C102 - Black Impressions", 500}, {"1.20.90", "Marked Images Sent to Mail", 5},
	} {
		x.integer(xerox+".6."+row.suffix, row.value).text(xerox+".8."+row.suffix, row.label)
	}
	out = append(out, x)

	xl := x.variant("xerox-labels", "Xerox without the impression scalars: black, color and total come from the label table, one of them only from a resettable row.")
	xl.without(xerox+".6.1.20.1", xerox+".8.1.20.1", xerox+".6.1.20.33", xerox+".8.1.20.33", xerox+".6.1.20.34", xerox+".8.1.20.34")
	xl.integer(xerox+".6.1.20.101", 47_000).text(xerox+".8.1.20.101", "Black Impressions")
	xl.integer(xerox+".6.1.20.102", 30_000).text(xerox+".8.1.20.102", "Colour Impressions")
	xl.integer(xerox+".6.1.30.103", 77_000).text(xerox+".8.1.30.103", "Total Impressions")
	out = append(out, xl)

	xa := xl.variant("xerox-ambiguous", "Xerox whose label table names black impressions twice with different counts: the split and the total are withheld.")
	xa.integer(xerox+".6.1.20.104", 46_000).text(xerox+".8.1.20.104", "Black Impressions")
	xa.integer(xerox+".6.1.20.105", 77_100).text(xerox+".8.1.20.105", "total impressions")
	xa.integer(xerox+".6.1.20.106", 77_200).text(xerox+".8.1.20.106", "Total Impressions (all)")
	xa.integer(xerox+".6.7", 1).text(xerox+".8.7", "Black Impressions (short row)")
	xa.text(xerox+".6.1.20.102", "30000").integer(xerox+".6.1.20.107", 29_000).text(xerox+".8.1.20.107", "Colour Impressions (printer)")
	out = append(out, xa)

	l := standardPrinter(printer{id: "lexmark", manufacturer: "Lexmark", sysObjectID: "1.3.6.1.4.1.641.1.5.7.6.19", model: "Lexmark CX622ade", firmware: "CXTPC.230.037",
		sysDescr: "Lexmark CX622ade", pages: 54_300, color: true, seed: 7},
		"Lexmark color MFP: the typed counter table with total, black, color, print and copy rows, scans summed from the scan table, firmware from the private tree.")
	for i, row := range [][2]int64{{2, 54_300}, {3, 31_000}, {4, 23_300}, {16, 40_000}, {32, 14_300}} {
		n := fmt.Sprint(i + 1)
		l.integer(lexmark+".2.1.1.2."+n, row[0]).integer(lexmark+".2.1.1.4."+n, row[1])
	}
	l.integer(lexmark+".3.1.1.4.1", 800).integer(lexmark+".3.1.1.4.2", 1_200)
	l.text("1.3.6.1.4.1.641.2.1.2.1.4.1", "CXTPC.230.037")
	out = append(out, l)

	lp := l.variant("dell", "Dell laser on a Lexmark engine: its own enterprise number maps to the Lexmark pack, and black and color come in print, copy and fax parts.")
	lp.device.Model = "Dell Color Laser 3110cn"
	lp.objectID(snmp.OIDSysObjectID, "1.3.6.1.4.1.674.10898.100.2.1.1.1").objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.674.10898.100.2.1.1.1")
	lp.text(snmp.OIDSysDescr, "Dell Color Laser 3110cn").text(snmp.OIDHrDeviceDescr, "Dell Color Laser 3110cn")
	lp.without(lexmark + ".2")
	for i, row := range [][2]int64{{2, 9_000}, {17, 3_000}, {33, 2_000}, {49, 100}, {18, 2_000}, {34, 1_500}, {50, 400}} {
		n := fmt.Sprint(i + 1)
		lp.integer(lexmark+".2.1.1.2."+n, row[0]).integer(lexmark+".2.1.1.4."+n, row[1])
	}
	out = append(out, lp)

	sh := standardPrinter(printer{id: "sharp", manufacturer: "Sharp", sysObjectID: "1.3.6.1.4.1.2385.3.1.180", model: "MX-3071", firmware: "1.0",
		sysDescr: "SHARP MX-3071", pages: 66_000, color: true, seed: 8},
		"Sharp color MFP: black and color totals from the counter table and the scan-to-mail send total chosen by its exact name.")
	for _, row := range []struct {
		suffix, name string
		value        int64
	}{
		{"5.4.61", "Total Output (B/W)", 40_000}, {"5.4.63", "Total Output (Color)", 26_000},
		{"5.4.71", "Scan to E-mail/FTP", 1_900}, {"5.4.72", "Scan to e-mail (color)", 700},
		{"5.4.81", "Scanner Count (B/W)", 1_500}, {"5.4.82", "Scanner Count (Color)", 1_100},
	} {
		sh.integer(sharp+".3."+row.suffix, row.value).text(sharp+".4."+row.suffix, row.name)
	}
	out = append(out, sh)

	sp := sh.variant("sharp-per-color", "Sharp without a send total: the scan count is the sum of the per-color scanner counts.")
	sp.without(sharp+".3.5.4.71", sharp+".4.5.4.71", sharp+".3.5.4.72", sharp+".4.5.4.72")
	out = append(out, sp)

	b := standardPrinter(printer{id: "brother", manufacturer: "Brother", sysObjectID: "1.3.6.1.4.1.2435.2.3.9.1", model: "MFC-L8900CDW series", firmware: "ZC",
		sysDescr: "Brother NC-8300h", pages: 42_000, color: true, seed: 9},
		"Brother color MFP: the packed counter and maintenance blocks, scan counts by place and firmware from the private tree.")
	b.raw(brother+".10.0", brotherRecords([2]int64{0x01, 25_000}, [2]int64{0x02, 17_000}, [2]int64{0x16, 42_100}))
	b.raw(brother+".8.0", brotherRecords([2]int64{0x81, 65}, [2]int64{0x82, 40}, [2]int64{0x83, 10}, [2]int64{0x84, 0},
		[2]int64{0x41, 7_300}, [2]int64{0x69, 9_000}, [2]int64{0x6A, 8_800}, [2]int64{0x6B, 8_700}))
	b.text(brother+".17.0", "ZC")
	for i, row := range [][2]int64{{1, 300}, {2, 200}, {3, 100}, {4, 9_999}} {
		n := fmt.Sprint(i + 1)
		b.integer(brother+".54.2.2.1.2."+n, row[0]).integer(brother+".54.2.2.1.3."+n, row[1])
	}
	out = append(out, b)

	bm := b.variant("brother-mono", "Brother black-and-white printer: one total in the counter block, one toner in the maintenance block, and scan rows without place types.")
	bm.device.Model = "HL-L5100DN series"
	bm.text(snmp.OIDSysDescr, "Brother NC-8800w, Firmware Ver.Q").text(snmp.OIDHrDeviceDescr, "HL-L5100DN series")
	bm.raw(brother+".10.0", brotherRecords([2]int64{0x00, 19_000}))
	bm.raw(brother+".8.0", brotherRecords([2]int64{0x81, 30}, [2]int64{0x41, 5_000}))
	bm.without(brother+".54.2.2.1.2", "1.3.6.1.2.1.43.11.1.1", "1.3.6.1.2.1.43.12", "1.3.6.1.2.1.43.10.2.1.6")
	bm.colorants("black").integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 1)
	bm.supplies(supplyRow{index: 1, colorant: 1, kind: 3, name: "Black Toner", unit: 19, max: 100, level: 30})
	out = append(out, bm)

	bn := b.variant("brother-no-total", "Brother whose counter block has black and color but no total: the total is their sum. The maintenance block is empty.")
	bn.raw(brother+".10.0", brotherRecords([2]int64{0x01, 25_000}, [2]int64{0x02, 17_000}))
	bn.text(brother+".8.0", "")
	bn.integer(brother+".54.2.2.1.3.5", 77)
	out = append(out, bn)

	bu := bm.variant("brother-mono-unproven", "Brother black-and-white printer that reports neither its marker colors nor a colorant table, so its color mode is unknown.")
	bu.without("1.3.6.1.2.1.43.10.2.1.6", "1.3.6.1.2.1.43.10.2.1.7", "1.3.6.1.2.1.43.12")
	out = append(out, bu)

	o := standardPrinter(printer{id: "oki", manufacturer: "OKI", sysObjectID: "1.3.6.1.4.1.2001.1.1.1.1.1", model: "C650", firmware: "A1.02",
		sysDescr: "OKI C650", pages: 23_500, color: true, seed: 10},
		"OKI color printer: the engine impression count as text, and toner levels from the private table because the standard table reports none.")
	o.text(oki+".1.1.1.2.1", "Engine").text(oki+".1.1.1.3.1", " 23500 ").text(oki+".1.1.1.5.1", "Impressions")
	for i := 1; i <= 7; i++ {
		o.integer(fmt.Sprintf("%s.9.1.%d", suppliesEntry, i), -2)
	}
	for i, name := range []string{"BLACK", "CYAN", "MAGENTA", "YELLOW", "WHITE"} {
		n := fmt.Sprint(i + 1)
		o.text(oki+".3.1.1.2."+n, name).text(oki+".3.1.1.3."+n, fmt.Sprint(90-15*i))
	}
	out = append(out, o)

	on := o.variant("oki-number", "OKI whose engine impression count is a number rather than text, with a full standard toner table.")
	on.integer(oki+".1.1.1.3.1", 23_500).without(suppliesEntry).supplies(
		supplyRow{index: 1, colorant: 1, kind: 3, name: "Black Toner", unit: 19, max: 100, level: 50},
		supplyRow{index: 2, colorant: 2, kind: 3, name: "Cyan Toner", unit: 19, max: 100, level: 51},
		supplyRow{index: 3, colorant: 3, kind: 3, name: "Magenta Toner", unit: 19, max: 100, level: 52},
		supplyRow{index: 4, colorant: 4, kind: 3, name: "Yellow Toner", unit: 19, max: 100, level: 53},
	)
	out = append(out, on)

	p := standardPrinter(printer{id: "pantum", manufacturer: "Pantum", sysObjectID: "1.3.6.1.4.1.40093.1.1", model: "P3300DW", firmware: "V1.2",
		sysDescr: "Pantum P3300DW", pages: 23_456, seed: 11},
		"Pantum mono printer: engine counter and its mirror, serial and model from the private tree, toner and drum percentages.")
	p.integer(pantum+".1.1.3.12", 23_456).integer(pantum+".6.4.1", 23_456)
	p.text(pantum+".1.1.1.5", "").text(pantum+".6.1.2", p.device.Serial).text(pantum+".10.1.1.4", p.device.Serial)
	p.text(pantum+".1.1.1.10", "P3300DW").text(pantum+".6.1.1", "Pantum P3300DW")
	p.integer(pantum+".1.1.3.13.2", 55).integer(pantum+".8.1.4", 80)
	out = append(out, p)

	pz := p.variant("pantum-engine-zero", "Pantum whose engine counter reads zero: the mirror counter is used, and only the second model value answers.")
	pz.integer(pantum+".1.1.3.12", 0).without(pantum+".1.1.1.10", pantum+".8.1.4")
	out = append(out, pz)

	pn := p.variant("pantum-new", "A new Pantum whose engine and mirror counters both read zero.")
	pn.integer(pantum+".1.1.3.12", 0).integer(pantum+".6.4.1", 0).integer(snmp.OIDPrtMarkerLifeCount, 0)
	out = append(out, pn)

	e := standardPrinter(printer{id: "epson", manufacturer: "Epson", sysObjectID: "1.3.6.1.4.1.1248.1.1.2.1.3.48.95.1", model: "WF-C5790 Series", firmware: "TA01N1",
		sysDescr: "EPSON WF-C5790 Series", pages: 10_000, color: true, seed: 12},
		"Epson color inkjet: black and color page counts that add up to the standard impression total.")
	e.integer(epson+".3.1.1", 4_000).integer(epson+".4.1.1", 6_000)
	out = append(out, e)

	em := e.variant("epson-mismatch", "Epson whose black and color pages do not add up to the total: no split is reported.")
	em.integer(epson+".4.1.1", 6_001)
	out = append(out, em)

	out = append(out,
		standardPrinter(printer{id: "samsung", manufacturer: "Samsung", sysObjectID: "1.3.6.1.4.1.236.11.5.1", model: "M332x 382x 402x Series", firmware: "V3.00.01.09",
			sysDescr: "Samsung M332x 382x 402x Series; V3.00.01.09     Aug-13-2020;Engine V1.00.06;NIC V6.01.00", pages: 31_000, seed: 13},
			"Samsung mono printer read through the standard Printer MIB only."),
		standardPrinter(printer{id: "honeywell", manufacturer: "Honeywell", sysObjectID: "1.3.6.1.4.1.20998.0.0.0.0", model: "PX4ie", firmware: "10.2",
			sysDescr: "Honeywell PX4ie;FW 10.2", pages: 5_000, seed: 14},
			"Honeywell label printer whose enterprise number is not Honeywell's: the vendor comes from the system description."),
		standardPrinter(printer{id: "unknown-vendor", manufacturer: "Unknown", sysObjectID: "1.3.6.1.4.1.99999.7", model: "Network Printer", firmware: "1.0",
			sysDescr: "Network Printer", pages: 1_234, color: true, seed: 15},
			"A printer whose vendor the agent cannot name: standard Printer MIB only."),
	)

	t := standardPrinter(printer{id: "toshiba", manufacturer: "Toshiba", sysObjectID: "1.3.6.1.4.1.1129.2.3.45.1", model: "e-STUDIO2525AC", firmware: "TG16",
		sysDescr: "TOSHIBA e-STUDIO2525AC", pages: 41_000, color: true, seed: 16},
		"Toshiba color MFP read through the standard Printer MIB, with values in the private branch the device walk collects.")
	t.integer("1.3.6.1.4.1.1129.2.3.50.1.3.21.6.1.2.1.1", 41_000).text("1.3.6.1.4.1.1129.2.3.50.1.3.21.6.1.3.1.1", "Total Counter")
	out = append(out, t)

	return out
}
