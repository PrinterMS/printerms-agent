package snmp

import (
	"errors"
	"testing"
)

type erroringWalks struct {
	*fakeSession
	fail map[string]bool
}

func (s erroringWalks) Walk(root string) ([]PDU, error) {
	if s.fail[root] {
		return nil, errors.New("request timeout")
	}
	return s.fakeSession.Walk(root)
}

func TestScanSourceNamesTheMeterAndItsParts(t *testing.T) {
	hp := func(adf, flatbed bool) *fakeSession {
		s := &fakeSession{scalars: map[string]PDU{}, walks: map[string][]PDU{
			hpScanSimplexCol: {IntPDU(hpScanSimplexCol+".2.0", 900)},
			hpScanDuplexCol:  {IntPDU(hpScanDuplexCol+".2.0", 50)},
		}}
		if adf {
			s.scalars[hpScanADFOID] = IntPDU(hpScanADFOID, 3000)
		}
		if flatbed {
			s.scalars[hpScanFlatbedOID] = IntPDU(hpScanFlatbedOID, 1000)
		}
		return s
	}
	brother := &fakeSession{walks: map[string][]PDU{
		brScanCountValCol: {IntPDU(brScanCountValCol+".1", 22), IntPDU(brScanCountValCol+".2", 17),
			IntPDU(brScanCountValCol+".4", 2)},
		brScanCountTypeCol: {IntPDU(brScanCountTypeCol+".1", 1), IntPDU(brScanCountTypeCol+".2", 2),
			IntPDU(brScanCountTypeCol+".4", 4)},
	}}
	brotherNoTypes := &fakeSession{walks: map[string][]PDU{brScanCountValCol: brother.walks[brScanCountValCol]}}
	km := func(scalar bool) *fakeSession {
		s := &fakeSession{scalars: map[string]PDU{kmRoot + ".3.1.5.1": IntPDU(kmRoot+".3.1.5.1", 700)}}
		if scalar {
			s.scalars[kmRoot+".1.5.0"] = IntPDU(kmRoot+".1.5.0", 5000)
		}
		return s
	}
	sharp := func(sendTotal bool) *fakeSession {
		s := &fakeSession{walks: map[string][]PDU{
			sharpNameCol:  {StrPDU(sharpNameCol+".7.2", "B/W Scanner Count")},
			sharpValueCol: {IntPDU(sharpValueCol+".7.2", 1200)},
		}}
		if sendTotal {
			s.walks[sharpNameCol] = append(s.walks[sharpNameCol], StrPDU(sharpNameCol+".7.1", "Scan to E-mail/FTP"))
			s.walks[sharpValueCol] = append(s.walks[sharpValueCol], IntPDU(sharpValueCol+".7.1", 5000))
		}
		return s
	}
	cases := []struct {
		name   string
		maker  string
		sess   Session
		scan   int64
		source string
	}{
		{"hp both scalars", "HP", hp(true, true), 4000, "hp:adf+flatbed"},
		{"hp adf only", "HP", hp(true, false), 3000, "hp:adf"},
		{"hp size tables", "HP", hp(false, false), 950, "hp:sizes"},
		{"hp size table fails", "HP", erroringWalks{hp(false, false), map[string]bool{hpScanDuplexCol: true}}, -1, ""},
		{"brother places, type 4 left out", "Brother", brother, 39, "brother:places"},
		{"brother without types", "Brother", brotherNoTypes, 41, "brother:all-rows"},
		{"brother type walk fails", "Brother", erroringWalks{brother, map[string]bool{brScanCountTypeCol: true}}, -1, ""},
		{"konica scans scalar", "Konica Minolta", km(true), 5000, "konica-minolta:scans"},
		{"konica scan/fax cell", "Konica Minolta", km(false), 700, "konica-minolta:scan-fax-cell"},
		{"sharp send total", "Sharp", sharp(true), 5000, "sharp:send-total"},
		{"sharp per color", "Sharp", sharp(false), 1200, "sharp:per-color"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if fake, ok := c.sess.(*fakeSession); ok && fake.scalars == nil {
				fake.scalars = map[string]PDU{}
			}
			got, _ := CollectVendorCounters(c.sess, c.maker)
			if c.scan < 0 {
				if got.Scan != nil || got.ScanSource != "" {
					t.Fatalf("want no scan, got %v %q", *got.Scan, got.ScanSource)
				}
				return
			}
			if got.Scan == nil || *got.Scan != c.scan || got.ScanSource != c.source {
				t.Fatalf("got %v %q, want %d %q", got.Scan, got.ScanSource, c.scan, c.source)
			}
		})
	}
}
