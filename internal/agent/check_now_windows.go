//go:build windows

package agent

import (
	"context"
	"errors"
	"log/slog"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/PrinterMS/printerms-agent/internal/publicstatus"
)

// ADR-0070
const checkNowEventSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x2;;;IU)"

const checkNowMinInterval = 30 * time.Second

// ADR-0070
func (a *Agent) checkNowLoop(ctx context.Context) {
	event, err := createCheckNowEvent()
	if err != nil {
		a.log.Warn("local check-now signal unavailable", slog.String("error", err.Error()))
		return
	}
	defer windows.CloseHandle(event) //nolint:errcheck // process-lifetime event
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		a.log.Warn("local check-now signal unavailable", slog.String("error", err.Error()))
		return
	}
	defer windows.CloseHandle(stop) //nolint:errcheck // closed on loop exit
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = windows.SetEvent(stop)
		case <-done:
		}
	}()
	handles := []windows.Handle{event, stop}
	var last time.Time
	for ctx.Err() == nil {
		result, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if err != nil {
			a.log.Warn("local check-now signal failed", slog.String("error", err.Error()))
			return
		}
		if result != windows.WAIT_OBJECT_0 || ctx.Err() != nil {
			if result == windows.WAIT_OBJECT_0+1 {
				return
			}
			continue
		}
		if !last.IsZero() && time.Since(last) < checkNowMinInterval {
			continue
		}
		last = time.Now()
		a.log.Info("heartbeat requested from this computer")
		a.sendHeartbeat(ctx)
	}
}

// ADR-0070
func createCheckNowEvent() (windows.Handle, error) {
	descriptor, err := windows.SecurityDescriptorFromString(checkNowEventSDDL)
	if err != nil {
		return 0, err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	name, err := windows.UTF16PtrFromString(publicstatus.CheckNowEventName)
	if err != nil {
		return 0, err
	}
	event, err := windows.CreateEvent(&attributes, 0, 0, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		_ = windows.CloseHandle(event)
		return 0, errors.New("the check-now event already exists")
	}
	if err != nil {
		return 0, err
	}
	return event, nil
}
