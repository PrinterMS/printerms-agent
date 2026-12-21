// ADR-0111
package snmp

import (
	"fmt"
	"testing"
)

func brotherScanTable(rows ...[3]int64) map[string][]PDU {
	walks := map[string][]PDU{}
	for _, row := range rows {
		suffix := fmt.Sprintf(".%d", row[0])
		walks[brScanCountTypeCol] = append(walks[brScanCountTypeCol], IntPDU(brScanCountTypeCol+suffix, row[1]))
		walks[brScanCountValCol] = append(walks[brScanCountValCol], IntPDU(brScanCountValCol+suffix, row[2]))
	}
	return walks
}

func TestCollectBrotherScannerSumsThePlaces(t *testing.T) {
	vc := collectBrotherCounters(&fakeSession{walks: brotherScanTable(
		[3]int64{1, 1, 6}, [3]int64{2, 3, 38351}, [3]int64{3, 4, 38357},
	)})

	wantInt(t, vc.Scan, 38357, "brother scanner scan places")
	if vc.Total != nil || vc.Mono != nil || vc.Color != nil {
		t.Errorf("scanner must report no print counters, got %+v", vc)
	}
}

func TestCollectBrotherScanIgnoresTypeFourRow(t *testing.T) {
	vc := collectBrotherCounters(&fakeSession{walks: brotherScanTable(
		[3]int64{1, 1, 22}, [3]int64{2, 2, 17}, [3]int64{3, 4, 2},
	)})

	wantInt(t, vc.Scan, 39, "brother scan places, type 4 left out")
}

func TestCollectBrotherScanPlacesLeaveUnknownTypesOut(t *testing.T) {
	vc := collectBrotherCounters(&fakeSession{walks: brotherScanTable(
		[3]int64{1, 1, 100}, [3]int64{2, 2, 20}, [3]int64{3, 9, 5000},
	)})

	wantInt(t, vc.Scan, 120, "brother scan places without unknown types")
}

func TestCollectBrotherScanWithOnlyTypeFourRowsIsUnknown(t *testing.T) {
	vc := collectBrotherCounters(&fakeSession{walks: brotherScanTable([3]int64{1, 4, 10}, [3]int64{2, 4, 20})})

	if vc.Scan != nil {
		t.Errorf("type-4 rows alone must yield nil scan, got %v", *vc.Scan)
	}
}
