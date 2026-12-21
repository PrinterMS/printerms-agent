package generate

import (
	"fmt"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func edgeCases() []*model {
	base := func(id, notes string) *model {
		return standardPrinter(printer{id: "edge", manufacturer: "Unknown", sysObjectID: "1.3.6.1.4.1.99999.3", model: "Office Printer", firmware: "1.0",
			sysDescr: "Office Printer", pages: 70_000, color: true, seed: 30}, notes).variant(id, notes)
	}
	var out []*model

	out = append(out, base("edge-toner-sentinels", "Toner rows with every special level: other (-1), unknown (-2), some remaining (-3), an empty cartridge, a level above its capacity, a zero capacity, and a negative capacity.").
		without(suppliesEntry).
		supplies(
			supplyRow{index: 1, colorant: 1, kind: 3, name: "Black Toner", unit: 19, max: 100, level: -1},
			supplyRow{index: 2, colorant: 2, kind: 3, name: "Cyan Toner", unit: 19, max: 100, level: -2},
			supplyRow{index: 3, colorant: 3, kind: 3, name: "Magenta Toner", unit: 19, max: 100, level: -3},
			supplyRow{index: 4, colorant: 4, kind: 3, name: "Yellow Toner", unit: 19, max: 100, level: 0},
			supplyRow{index: 5, kind: 9, name: "Drum Unit", unit: 7, max: 1_000, level: 1_500},
			supplyRow{index: 6, kind: 4, name: "Waste Toner Box", unit: 19, max: 0, level: 0},
			supplyRow{index: 7, kind: 15, name: "Fuser", unit: 19, max: -1, level: 50},
			supplyRow{index: 8, kind: 21, name: "Ink Cartridge", unit: 19, max: -3, level: -3},
		))

	out = append(out, base("edge-supply-names", "Supply rows that need a name or a color guessed: two rows with the same description, rows with no description, a row whose colorant is missing, and color words only in the description.").
		without(suppliesEntry, "1.3.6.1.2.1.43.12").
		colorants("black", "unknown").
		supplies(
			supplyRow{index: 1, colorant: 1, kind: 3, name: "Toner", unit: 19, max: 100, level: 40},
			supplyRow{index: 2, colorant: 2, kind: 3, name: "Toner", unit: 19, max: 100, level: 50},
			supplyRow{index: 3, colorant: 9, kind: 3, name: "", unit: 19, max: 100, level: 60},
			supplyRow{index: 4, kind: 3, name: "TK-5240M magenta", unit: 19, max: 100, level: 70},
			supplyRow{index: 5, kind: 1, name: "Staple cartridge", unit: 19, max: 100, level: 80},
			supplyRow{index: 6, kind: 3, name: "Toner Cartridge Yellow (High Yield)", unit: 19, max: 100, level: 90},
			supplyRow{index: 7, kind: 32, name: "Imaging Unit", unit: 19, max: 100, level: 10},
			supplyRow{index: 8, kind: 3, name: "\x00\x01", unit: 19, max: 100, level: 20},
		))

	wrap := base("edge-counter-wrap", "Page counters at the edges of their range: the largest 32-bit value, a value past it, a negative value, and a Kyocera engine whose counters wrapped.")
	wrap.integer(snmp.OIDPrtMarkerLifeCount, 4_294_967_295)
	wrap.integer("1.3.6.1.2.1.43.10.2.1.4.1.2", 4_294_967_301).integer("1.3.6.1.2.1.43.10.2.1.4.1.3", -5)
	wrap.objectID(snmp.OIDSysObjectID, "1.3.6.1.4.1.1347.41").objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.1347.41")
	wrap.device.Manufacturer = "Kyocera"
	wrap.text(snmp.OIDSysDescr, "KYOCERA Document Solutions Printing System")
	wrap.integer("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1", 4_294_967_295).integer("1.3.6.1.4.1.1347.42.3.1.2.1.1.2.1", -1)
	wrap.integer("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.3", 0).integer("1.3.6.1.4.1.1347.42.3.1.2.1.1.2.3", 9_223_372_036_854_775_807)
	out = append(out, wrap)

	zero := base("edge-zero", "A new printer: every page counter is zero and the toner is full.")
	zero.integer(snmp.OIDPrtMarkerLifeCount, 0).integer(snmp.OIDSysUpTime, 0)
	out = append(out, zero)

	text := base("edge-odd-text", "Text a real printer can send: Central European text in the old Windows code page, control characters, markup, a console longer than eight lines, an alert longer than 240 bytes, more than 16 alerts, and padding with zero bytes.")
	text.raw(snmp.OIDSysDescr, []byte("Irodai nyomtat\xf3 \xe1rv\xedzt\xfbr\xf5 \x8a\x9e\x00"))
	text.raw(snmp.OIDHrDeviceDescr, []byte("Nyomtat\xf3 <b>&amp;</b> \"quoted\"\t\r\n"))
	text.raw(snmp.OIDPrtGeneralSerialNumber, []byte("  SANITIZED-EDGE-ODD\x00\x00 "))
	text.without("1.3.6.1.2.1.43.16", "1.3.6.1.2.1.43.18")
	for i := 1; i <= 10; i++ {
		text.text(fmt.Sprintf("1.3.6.1.2.1.43.16.5.1.2.1.%d", i), fmt.Sprintf("Line %d\x07 of the console, which is long", i))
	}
	long := strings.Repeat("Paper jam in the duplex unit, open cover B and remove the paper. ", 6)
	var rows []alertRow
	for i := 1; i <= 20; i++ {
		row := alertRow{index: i, severity: 4, training: 4, group: 8, code: int64(800 + i), text: fmt.Sprintf("Tray %d empty", i)}
		switch i {
		case 3:
			row.text = long
		case 18:
			row.severity, row.training, row.code, row.text = 3, 5, 8, "Paper jam \xe1t \x01\x02 a h\xe1tlapon"
		case 19:
			row.severity, row.text = 1, ""
		case 20:
			row.severity, row.training, row.group, row.code = 5, 6, 13, 1102
		}
		rows = append(rows, row)
	}
	text.alerts(rows...)
	text.without("1.3.6.1.2.1.43.18.1.1.2.1.5", "1.3.6.1.2.1.43.18.1.1.8.1.6")
	text.text("1.3.6.1.2.1.43.18.1.1.3.1.7", "warning")
	text.integer("1.3.6.1.2.1.43.18.1.1.2.1.21", 0).integer("1.3.6.1.2.1.43.18.1.1.3.1.21", 0)
	text.integer("1.3.6.1.2.1.43.18.1.1.4.1.21", 0).integer("1.3.6.1.2.1.43.18.1.1.7.1.21", 0).text("1.3.6.1.2.1.43.18.1.1.8.1.21", "")
	text.integer("1.3.6.1.2.1.43.18.1.1.2.1."+strings.Repeat("9.", 64)+"1", 4)
	text.integer("1.3.6.1.2.1.43.18.1.1.4.1.22", 5).integer("1.3.6.1.2.1.43.18.1.1.8.1.22", 1)
	out = append(out, text)

	for _, status := range []struct {
		id      string
		state   int64
		bits    []byte
		console []string
		notes   string
	}{
		{"edge-printer-down", 5, []byte{0xff, 0xff}, []string{"SC542 Call service", "Fuser error"}, "A printer that is down with every error bit set and a service code on its console."},
		{"edge-printer-printing", 4, []byte{0x04}, []string{"Printing", "Toner low (C)"}, "A printer that is printing with only the toner-low bit set."},
		{"edge-printer-warming", 1, []byte{}, nil, "A printer in an unnamed state with an empty error value and no console."},
	} {
		m := base(status.id, status.notes)
		m.integer(snmp.OIDHrPrinterStatus, status.state).raw(snmp.OIDHrPrinterDetectedErrorState, status.bits)
		m.without("1.3.6.1.2.1.43.16")
		m.console(status.console...)
		out = append(out, m)
	}

	sparse := base("edge-sparse", "A device that answers only its name and system object: no Printer MIB, no host resources and no vendor tree.")
	sparse.without("1.3.6.1.2.1.43", "1.3.6.1.2.1.25", "1.3.6.1.4.1.2699", "1.3.6.1.2.1.2")
	out = append(out, sparse)

	mono := base("edge-mono-no-colors", "A black-and-white printer that does not report its color count: one black toner, no colorant table, and a page counter in sheets.")
	mono.without(suppliesEntry, "1.3.6.1.2.1.43.12", "1.3.6.1.2.1.43.10.2.1.6", "1.3.6.1.2.1.43.10.2.1.7")
	mono.integer(snmp.OIDPrtMarkerCounterUnit, 8)
	mono.supplies(supplyRow{index: 1, kind: 3, name: "Black Cartridge", unit: 15, max: 1_200, level: 300})
	out = append(out, mono)

	hp := base("edge-hp-plain-text", "An HP printer known only by the name in its system description, whose private values have no symbol-set prefix, or a prefix followed by control bytes.")
	hp.device.Manufacturer = "HP"
	hp.objectID(snmp.OIDSysObjectID, "1.3.6.1.4.1.99999.11").objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.99999.11")
	hp.text(snmp.OIDSysDescr, "HP LaserJet 400 M401dne")
	hp.text("1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0", "SANITIZED-HP-PLAIN")
	hp.raw("1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.2.0", []byte{0x00, 0x15, 'L', 'J', 0x01, 0x00})
	hp.raw("1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.6.0", []byte{0x00, 0x15, 0x00, 0x00})
	hp.raw("1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2.2.0", []byte{})
	hp.integer("1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.2.5.0", 70_000).integer("1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.2.6.0", 70_000)
	out = append(out, hp)

	kinds := base("edge-supply-kinds", "Supply rows whose type is other or missing, so the kind comes from the description; two identical black toners; a nameless black toner; and rows and colorants with a malformed index.")
	kinds.without(suppliesEntry, "1.3.6.1.2.1.43.12")
	kinds.colorants("black", "cyan")
	kinds.text("1.3.6.1.2.1.43.12.1.1.4.1.3.7", "magenta").text("1.3.6.1.2.1.43.12.1.1.4.1", "yellow")
	kinds.supplies(
		supplyRow{index: 1, colorant: 1, kind: 1, name: "Waste Toner Container", unit: 19, max: 100, level: 30},
		supplyRow{index: 2, colorant: 0, kind: 1, name: "Photoconductor Unit", unit: 19, max: 100, level: 40},
		supplyRow{index: 3, colorant: 0, kind: 1, name: "Fuser Kit", unit: 19, max: 100, level: 50},
		supplyRow{index: 4, colorant: 2, kind: 1, name: "Cyan Ink Cartridge", unit: 19, max: 100, level: 60},
		supplyRow{index: 5, colorant: 0, kind: 1, name: "Transfer Belt", unit: 19, max: 100, level: 70},
		supplyRow{index: 6, colorant: 1, kind: 3, name: "Black Toner", unit: 19, max: 100, level: 80},
		supplyRow{index: 7, colorant: 1, kind: 3, name: "Black Toner", unit: 19, max: 100, level: 90},
		supplyRow{index: 8, colorant: 1, kind: 3, name: "", unit: 19, max: 100, level: 15},
		supplyRow{index: 9, colorant: 0, kind: 3, name: "Stitching wire", unit: 19, max: 100, level: 25},
	)
	kinds.without(suppliesEntry + ".5.1.5")
	kinds.text(suppliesEntry+".6.1.9.9", "Toner in a three-part row").integer(suppliesEntry+".9.1.9.9", 10)
	out = append(out, kinds)

	second := base("edge-marker-second-row", "The page counter only in the second marker row, counted in sheets: the standard total falls back to the counter table.")
	second.without("1.3.6.1.2.1.43.10.2.1.4", "1.3.6.1.2.1.43.10.2.1.3")
	second.integer("1.3.6.1.2.1.43.10.2.1.4.1.2", 12_345).integer("1.3.6.1.2.1.43.10.2.1.3.1.2", 8)
	second.text("1.3.6.1.2.1.43.5.1.1.17.2", "  ")
	out = append(out, second)

	two := base("edge-marker-two-rows", "Two marker rows and no first row: the standard total is ambiguous and withheld.")
	two.without("1.3.6.1.2.1.43.10.2.1.4")
	two.integer("1.3.6.1.2.1.43.10.2.1.4.1.2", 12_345).integer("1.3.6.1.2.1.43.10.2.1.4.1.3", 678)
	out = append(out, two)

	bad := base("edge-marker-invalid", "A single marker row with a negative count and an unknown counter unit.")
	bad.without("1.3.6.1.2.1.43.10.2.1.4")
	bad.integer("1.3.6.1.2.1.43.10.2.1.4.1.2", -5).integer(snmp.OIDPrtMarkerCounterUnit, 99)
	out = append(out, bad)

	serials := base("edge-serial-conflict", "Two different serial numbers in the general table: the standard serial is withheld.")
	serials.text("1.3.6.1.2.1.43.5.1.1.17.2", "SANITIZED-EDGE-OTHER")
	out = append(out, serials)

	addresses := base("edge-addresses", "Network addresses inside values the agent reports: they must be held back from labels, codes and identity text.")
	addresses.text(snmp.OIDHrDeviceDescr, "Printer at 192.168.10.20")
	addresses.without("1.3.6.1.2.1.43.16").console("Connect to http://10.0.0.5/status", "Ready")
	addresses.text(suppliesEntry+".6.1.2", "Toner for printer-01@example.com")
	addresses.text("1.3.6.1.4.1.2699.1.2.1.2.1.1.3.1", "MFG:Unknown;MDL:Office Printer;SN:00-00-5E-00-53-1E;")
	out = append(out, addresses)

	longIdentity := base("edge-long-identity", "Identity values longer than the agent keeps, cut inside a multi-byte character, and a device ID with no fields the agent keeps.")
	longIdentity.text(snmp.OIDSysDescr, "Office printer: "+strings.Repeat("ő", 200))
	longIdentity.text("1.3.6.1.4.1.2699.1.2.1.2.1.1.3.1", "MFG:Unknown;MDL:"+strings.Repeat("Ő", 300)+";")
	longIdentity.text("1.3.6.1.4.1.2699.1.2.1.2.1.1.3.2", "DES:Office printer;URF:W8,SRGB24;")
	out = append(out, longIdentity)

	disagree := base("edge-colors-disagree", "A marker table that says one color and a colorant table that says four: the color mode stays unknown.")
	disagree.integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 1)
	out = append(out, disagree)

	uneven := base("edge-marker-colors-uneven", "Two marker rows with process colors but only one with spot colors, and a colorant table with an other entry.")
	uneven.integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 1).integer("1.3.6.1.2.1.43.10.2.1.6.1.2", 1)
	uneven.without("1.3.6.1.2.1.43.12").colorants("other", "black")
	out = append(out, uneven)

	unknown := base("edge-marker-colors-unknown", "A marker row with no colors at all next to a black row, and a colorant the agent does not know: the color mode stays unknown.")
	unknown.integer("1.3.6.1.2.1.43.10.2.1.6.1.1", 0).integer("1.3.6.1.2.1.43.10.2.1.6.1.2", 1).integer("1.3.6.1.2.1.43.10.2.1.7.1.2", 0)
	unknown.without("1.3.6.1.2.1.43.12").colorants("black", "red")
	out = append(out, unknown)

	return out
}
