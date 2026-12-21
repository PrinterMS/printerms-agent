package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

// ADR-0072
func fingerprintStatus(s proto.DeviceStatus) string {
	s.CapturedAt = time.Time{}
	s.PageCountTotal = nil
	return hashFingerprint(s)
}

// ADR-0072
func fingerprintSupplies(readings []proto.SupplyReading) string {
	stripped := make([]proto.SupplyReading, len(readings))
	copy(stripped, readings)
	for i := range stripped {
		stripped[i].CapturedAt = time.Time{}
	}
	return hashFingerprint(stripped)
}

// ADR-0072
func fingerprintCounters(r proto.CounterReading) string {
	r.CapturedAt = time.Time{}
	r.UptimeSec = nil
	return hashFingerprint(r)
}

// ADR-0072
func hashFingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
