package snmp

import "encoding/binary"

const brInfoCounter = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.10.0"

const brScanCountValCol = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.54.2.2.1.3"

// ADR-0111
const brScanCountTypeCol = "1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.54.2.2.1.2"

const (
	brotherItemTotalMono = 0x00
	brotherItemMono      = 0x01
	brotherItemColor     = 0x02
	brotherItemImage     = 0x16
)

// ADR-0111
func parseBrotherTLV(b []byte) map[byte]int64 {
	out := map[byte]int64{}
	for i := 0; i+7 <= len(b); i += 7 {
		id := b[i]
		if id == 0xFF {
			break
		}
		out[id] = int64(binary.BigEndian.Uint32(b[i+3 : i+7]))
	}
	return out
}

// ADR-0111
func collectBrotherCounters(sess Session) VendorCounters {
	scan, scanSource := brotherScanCount(sess)
	vc := VendorCounters{Scan: scan, ScanSource: scanSource}
	pdus, err := strictGet(sess, []string{brInfoCounter})
	if err != nil {
		return vc
	}
	raw := getBytes(pdus, brInfoCounter)
	if len(raw) == 0 {
		return vc
	}
	items := parseBrotherTLV(raw)

	if v, ok := items[brotherItemMono]; ok {
		vc.Mono = int64Ptr(v)
	}
	if v, ok := items[brotherItemColor]; ok {
		vc.Color = int64Ptr(v)
	}
	if vc.Color != nil {
		if v, ok := items[brotherItemImage]; ok {
			vc.Total = int64Ptr(v)
		} else {
			vc.Total = sumPtrN(vc.Mono, vc.Color)
		}
	} else if v, ok := items[brotherItemTotalMono]; ok {
		vc.Total = int64Ptr(v)
		if vc.Mono == nil {
			vc.Mono = int64Ptr(v)
		}
	}
	return vc
}

// ADR-0111
func brotherScanCount(sess Session) (*int64, string) {
	values, err := strictWalk(sess, brScanCountValCol)
	if err != nil {
		return nil, ""
	}
	types, err := strictWalk(sess, brScanCountTypeCol)
	if err != nil {
		return nil, ""
	}
	if len(types) == 0 {
		var sum *int64
		for _, p := range values {
			if p.IsInt {
				sum = sumPtrN(sum, &p.Int)
			}
		}
		return sum, "brother:all-rows"
	}
	placeOf := indexBySuffix(brScanCountTypeCol, types)
	var parts *int64
	for suffix, value := range indexBySuffix(brScanCountValCol, values) {
		place, ok := placeOf[suffix]
		if !value.IsInt || !ok || !place.IsInt {
			continue
		}
		switch place.Int {
		case 1, 2, 3:
			v := value.Int
			parts = sumPtrN(parts, &v)
		}
	}
	return parts, "brother:places"
}

func int64Ptr(v int64) *int64 { return &v }
