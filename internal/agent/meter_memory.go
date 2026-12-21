package agent

import (
	"log/slog"
	"maps"

	"github.com/PrinterMS/printerms-agent/internal/meterstate"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0071
func (a *Agent) meterMemoryFor(key, rule string) meterstate.Memory {
	a.meterMemoryMu.Lock()
	defer a.meterMemoryMu.Unlock()
	memory, ok := a.meterMemory[key]
	if !ok || memory.Rule != rule {
		return meterstate.Memory{Rule: rule}
	}
	return memory
}

func (a *Agent) rememberMeters(key string, memory meterstate.Memory) {
	a.meterMemoryMu.Lock()
	defer a.meterMemoryMu.Unlock()
	if current, ok := a.meterMemory[key]; ok && current == memory {
		return
	}
	if a.meterMemory == nil {
		a.meterMemory = map[string]meterstate.Memory{}
	}
	a.meterMemory[key] = memory
	a.meterMemoryDirty = true
}

// ADR-0071
func (a *Agent) persistMeterMemory() {
	if a.cfg == nil {
		return
	}
	a.meterMemoryMu.Lock()
	defer a.meterMemoryMu.Unlock()
	if !a.meterMemoryDirty {
		return
	}
	if err := a.cfg.SaveMeterMemory(maps.Clone(a.meterMemory)); err != nil {
		a.log.Warn("persist meter memory failed", slog.String("error", err.Error()))
		return
	}
	a.meterMemoryDirty = false
}

// ADR-0071
func learnMeters(memory meterstate.Memory, vendor snmp.VendorCounters, hasVendor bool,
	total *int64, unit, source string) meterstate.Memory {
	if hasVendor {
		memory.Split = memory.Split || vendor.SplitReported()
		memory.Color = memory.Color || vendor.ColorObserved()
		if memory.ScanSource == "" && vendor.Scan != nil {
			memory.ScanSource = vendor.ScanSource
		}
	}
	if memory.TotalSource == "" && total != nil && unit == proto.CounterUnitImpressions {
		memory.TotalSource = source
	}
	return memory
}

// ADR-0071
func splitMissing(memory meterstate.Memory, vendor snmp.VendorCounters) bool {
	return (memory.Split && !vendor.SplitReported()) || (memory.Color && !vendor.ColorObserved())
}

// ADR-0071
func guardRememberedScan(memory meterstate.Memory, vendor snmp.VendorCounters) snmp.VendorCounters {
	if memory.ScanSource != "" && vendor.Scan != nil && vendor.ScanSource != memory.ScanSource {
		vendor.Scan, vendor.ScanSource = nil, ""
	}
	return vendor
}

// ADR-0071
func ippTotalAllowed(memory meterstate.Memory, total *int64, unit string, vendor snmp.VendorCounters, hasVendor, totalIsMono bool) bool {
	mayReplace := !hasVendor || ippMayReplaceTotal(total, vendor, totalIsMono)
	switch memory.TotalSource {
	case "":
		return (total == nil || unit != proto.CounterUnitImpressions) && mayReplace
	case meterstate.TotalIPP:
		return mayReplace
	default:
		return false
	}
}
