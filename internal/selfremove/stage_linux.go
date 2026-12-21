//go:build linux

package selfremove

import (
	"os"
	"time"
)

const systemdRuntimeDir = "/run/printerms-agent"

func stageCleaner(p Plan) (platformStage, error) {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return stagePrivilegedHelperAt(systemdRuntimeDir, 8*time.Second, 0)
	}
	return legacyStageCleaner(p)
}
