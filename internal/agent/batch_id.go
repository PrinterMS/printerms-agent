package agent

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"
)

var lastBatchIDTime atomic.Uint64

// ADR-0068
func randomID() string {
	now := uint64(time.Now().UnixNano())
	for {
		previous := lastBatchIDTime.Load()
		if now <= previous {
			now = previous + 1
		}
		if lastBatchIDTime.CompareAndSwap(previous, now) {
			break
		}
	}
	b := make([]byte, 8)
	_, _ = cryptorand.Read(b)
	return fmt.Sprintf("%016x%s", now, hex.EncodeToString(b))
}
