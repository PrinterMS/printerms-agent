package agent

import (
	"log/slog"
	"os"
	"path/filepath"

	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/selfupdate"
)

// ADR-0088
func (a *Agent) protectAllowed() bool {
	if a.cfg == nil || !a.authenticatedHeartbeatSeen.Load() {
		return false
	}
	return !selfupdate.PendingTransaction(a.cfg.DataDir) && !config.TokenProtectionHeld(a.cfg.DataDir)
}

// ADR-0088
func (a *Agent) installedSetupReadsProtectedToken() bool {
	return config.SetupReadsProtectedToken(a.installDir)
}

// ADR-0088
func (a *Agent) protectedWriteAllowed() bool {
	return config.TokenProtectionAvailable() && a.protectAllowed() && a.installedSetupReadsProtectedToken()
}

// ADR-0088
func (a *Agent) saveToken(token string) error {
	if a.protectedWriteAllowed() {
		return a.cfg.SaveProtectedToken(token)
	}
	return a.cfg.SaveToken(token)
}

// ADR-0088
func (a *Agent) protectStoredToken() {
	if a.cfg == nil || a.client == nil || !config.TokenProtectionAvailable() || a.tokenProtectionFailed.Load() {
		return
	}
	a.tokenRotationMu.Lock()
	defer a.tokenRotationMu.Unlock()
	if !a.protectedWriteAllowed() {
		return
	}
	path := a.cfg.TokenPath()
	if config.TokenFileStorage(path) == config.TokenStorageDPAPI {
		return
	}
	token, err := config.ReadTokenFile(path)
	if err != nil || token == "" || token != a.client.Token() {
		return
	}
	if err := a.cfg.SaveProtectedToken(token); err != nil {
		a.tokenProtectionFailed.Store(true)
		a.log.Warn("device token protection failed; keeping the plaintext token file", slog.String("error", err.Error()))
		return
	}
	stored, err := config.ReadTokenFile(path)
	if err != nil || stored != token {
		a.tokenProtectionFailed.Store(true)
		if restoreErr := a.cfg.SaveToken(token); restoreErr != nil {
			a.log.Error("protected device token did not read back and the plaintext token could not be restored",
				slog.String("error", restoreErr.Error()))
			return
		}
		a.log.Error("protected device token did not read back; restored the plaintext token file")
		return
	}
	a.log.Info("device token is now stored protected with Windows DPAPI (machine scope)")
}

// ADR-0088
func (a *Agent) tokenStorage() string {
	if a.cfg == nil {
		return config.TokenStorageFile
	}
	return config.TokenFileStorage(a.cfg.TokenPath())
}

// ADR-0088
func executableDirectory() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	return filepath.Dir(executable)
}
