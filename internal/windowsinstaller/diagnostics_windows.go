//go:build windows

package windowsinstaller

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const maximumAgentDiagnosticBytes int64 = 32 << 10

// ADR-0122
func logAgentFailureDiagnostics(paths Paths, manager *mgr.Mgr, logger *slog.Logger) {
	if logger == nil {
		return
	}
	if manager != nil {
		logCollectorServiceStatus(manager, logger)
	}
	logPath := filepath.Join(paths.DataDir, "agent.log")
	tail, err := readRegularFileTailNoFollow(logPath, maximumAgentDiagnosticBytes)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		logger.Warn("agent diagnostics could not read the pre-rollback log", slog.String("error", err.Error()))
		return
	}
	tail = strings.TrimSpace(strings.ReplaceAll(tail, "\x00", "�"))
	if tail == "" {
		return
	}
	logger.Warn("agent log tail captured before rollback", slog.String("tail", RedactSecrets(tail)))
}

func logCollectorServiceStatus(manager *mgr.Mgr, logger *slog.Logger) {
	service, err := manager.OpenService(CollectorServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return
	}
	if err != nil {
		logger.Warn("collector service diagnostics unavailable", slog.String("error", err.Error()))
		return
	}
	defer func() { _ = service.Close() }()
	status, err := service.Query()
	if err != nil {
		logger.Warn("collector service status query failed", slog.String("error", err.Error()))
		return
	}
	logger.Warn("collector service status before rollback",
		slog.Int("state", int(status.State)),
		slog.Uint64("windows_exit_code", uint64(status.Win32ExitCode)),
		slog.Uint64("service_exit_code", uint64(status.ServiceSpecificExitCode)),
	)
}

// ADR-0122
func readRegularFileTailNoFollow(path string, limit int64) (string, error) {
	if limit <= 0 {
		return "", errors.New("diagnostic read limit must be positive")
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		return "", err
	}
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = windows.CloseHandle(handle)
		return "", err
	}
	if information.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(handle)
		return "", errors.New("agent diagnostic log is not a direct regular file")
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return "", errors.New("open agent diagnostic log handle")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("agent diagnostic log is not a regular file")
	}
	start := max(info.Size()-limit, 0)
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return "", fmt.Errorf("seek agent diagnostic log: %w", err)
	}
	payload, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return "", fmt.Errorf("read agent diagnostic log: %w", err)
	}
	if start > 0 {
		lineEnd := bytes.IndexByte(payload, '\n')
		if lineEnd < 0 {
			return "", nil
		}
		payload = payload[lineEnd+1:]
	}
	return string(payload), nil
}
