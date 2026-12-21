package discovery

import (
	"context"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type withheldCountersSession struct{ counterType int64 }

func (s withheldCountersSession) Get(oids []string) ([]snmp.PDU, error) {
	var out []snmp.PDU
	for _, oid := range oids {
		switch oid {
		case snmp.OIDSysObjectID:
			out = append(out, snmp.StrPDU(oid, "1.3.6.1.4.1.641.1"))
		case snmp.OIDPrtGeneralSerialNumber:
			out = append(out, snmp.StrPDU(oid, "LEX-1"))
		}
	}
	return out, nil
}

func (s withheldCountersSession) Walk(root string) ([]snmp.PDU, error) {
	switch root {
	case "1.3.6.1.4.1.641.6.4.2.1.1.2":
		return []snmp.PDU{snmp.IntPDU(root+".1.1", s.counterType), snmp.IntPDU(root+".1.2", s.counterType)}, nil
	case "1.3.6.1.4.1.641.6.4.2.1.1.4":
		return []snmp.PDU{snmp.IntPDU(root+".1.1", 900), snmp.IntPDU(root+".1.2", 500)}, nil
	}
	return nil, nil
}

func (s withheldCountersSession) Close() error { return nil }

func TestProbeStillFindsAPrinterWhoseVendorCounterIsWithheld(t *testing.T) {
	for name, counterType := range map[string]int64{"withheld split": 3, "withheld total": 2} {
		t.Run(name, func(t *testing.T) {
			dial := func(snmp.Config) (snmp.Session, error) { return withheldCountersSession{counterType}, nil }

			ident, err := NewProber(dial, []string{"public"}, nil, 0, 0).Probe(context.Background(), "10.0.0.90")

			if err != nil || ident.Serial != "LEX-1" || ident.Manufacturer != "Lexmark" {
				t.Fatalf("identity = %+v, %v", ident, err)
			}
		})
	}
}
