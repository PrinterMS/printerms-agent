package agent

import (
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0071
func ippMayReplaceTotal(total *int64, vendor snmp.VendorCounters, totalIsMono bool) bool {
	return !vendor.SplitReported() && (total != nil || !totalIsMono || !vendor.TotalWithheld)
}

// ADR-0071
func signedTotalBillsAsMono(plan collectorPlan, total *int64, unit string, vendor snmp.VendorCounters) bool {
	return plan.totalIsMono && !vendor.ColorObserved() && total != nil && unit == proto.CounterUnitImpressions
}
