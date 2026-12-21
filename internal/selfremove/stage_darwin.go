//go:build darwin

package selfremove

import (
	"os"
	"time"
)

// ADR-0083
func stageCleaner(p Plan) (platformStage, error) {
	if os.Geteuid() == 0 {
		return legacyStageCleaner(p)
	}
	return stagePrivilegedHelperAt(defaultDarwinLayout.RuntimeDir, 8*time.Second, 0)
}
