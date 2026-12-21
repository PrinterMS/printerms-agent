package devicewalk

import (
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestWalkKeepsPackedNumericValuesAsHex(t *testing.T) {
	brother := "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.2435.2.3.9.1"),
		snmp.BytesPDU("1.3.6.1.2.1.25.3.5.1.2.1", []byte{0x04, 0x80}),
		snmp.BytesPDU(brother+".10.0", []byte{0x00, 0x01, 0x04, 0x00, 0x00, 0xaf, 0xc8, 0xff}),
		snmp.BytesPDU(brother+".8.0", append([]byte{0x11, 0x01, 0x04}, []byte("E7X123456")...)),
		snmp.BytesPDU(brother+".11.0", []byte{0x00, 0x01, 0x02}),
		snmp.BytesPDU("1.3.6.1.2.1.25.3.5.1.2.2", []byte(strings.Repeat("\x01", maxBinaryBytes+1))),
	)

	values, _ := flatten(t, d, Identity{
		Manufacturer: "Brother", Model: "Brother ADS-2400N", Serial: "E7X123456",
		SysObjectID: "1.3.6.1.4.1.2435.2.3.9.1",
	})

	want := map[string]string{
		"1.3.6.1.2.1.25.3.5.1.2.1": "hex:0480",
		brother + ".10.0":          "hex:0001040000afc8ff",
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Fatalf("%s = %q, want %q", oid, got, expected)
		}
	}
	for _, oid := range []string{brother + ".8.0", brother + ".11.0", "1.3.6.1.2.1.25.3.5.1.2.2"} {
		if got := values[oid]; !strings.HasPrefix(got, "<bytes len=") {
			t.Fatalf("%s = %q, want keyed digest", oid, got)
		}
	}
}

func TestWalkKeepsHPScannedMediaRealsAsHex(t *testing.T) {
	media := "1.3.6.1.4.1.11.2.3.9.4.2.1.1.16.2"
	d := device(
		snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.11.2.3.9.5"),
		snmp.IntPDU(media+".1.1.26.0", 2964),
		snmp.BytesPDU(media+".1.2.26.0", []byte{0x46, 0x3a, 0xb4, 0x00}),
		snmp.BytesPDU(media+".1.4.45.0", []byte("?333")),
		snmp.BytesPDU(media+".1.5.2.0", []byte{0x40, 0x00, 0x00, 0x00}),
		snmp.BytesPDU(media+".2.0", []byte{0x45, 0x7d, 0x90, 0x00}),
	)

	values, _ := flatten(t, d, Identity{
		Manufacturer: "HP", Model: "HP 9250C Digital Sender", Serial: "CN12345678",
		SysObjectID: "1.3.6.1.4.1.11.2.3.9.5",
	})

	want := map[string]string{
		media + ".1.2.26.0": "hex:463ab400",
		media + ".1.4.45.0": "hex:3f333333",
		media + ".1.5.2.0":  "hex:40000000",
		media + ".2.0":      "hex:457d9000",
	}
	for oid, expected := range want {
		if got := values[oid]; got != expected {
			t.Errorf("%s = %q, want %q", oid, got, expected)
		}
	}
	if got := values[media+".1.1.26.0"]; got != "int" {
		t.Errorf("simplex count = %q, want an integer", got)
	}
}
