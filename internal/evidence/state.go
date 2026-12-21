package evidence

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/boundary"
)

const (
	StateFile        = "evidence-state.json"
	maxStateBytes    = 8 << 20
	maxStateDevices  = 20000
	FragileWait      = 30 * 24 * time.Hour
	stateRetention   = 120 * 24 * time.Hour
	stateFileVersion = 1
)

type DeviceState struct {
	SysObjectID  string    `json:"sys_object_id,omitempty"`
	Firmware     string    `json:"firmware,omitempty"`
	Cursor       string    `json:"cursor,omitempty"`
	SurveyDoneAt time.Time `json:"survey_done_at"`
	SurveyRunAt  time.Time `json:"survey_run_at"`
	ReadAt       time.Time `json:"read_at"`
	ForcedAt     time.Time `json:"forced_at"`
	FragileUntil time.Time `json:"fragile_until"`
	Fragile      bool      `json:"fragile,omitempty"`
	IPP          bool      `json:"ipp,omitempty"`
	PrinterMIB   bool      `json:"printer_mib,omitempty"`
	SeenAt       time.Time `json:"seen_at"`
}

type stateFile struct {
	Version int                    `json:"version"`
	Devices map[string]DeviceState `json:"devices"`
}

type Store struct {
	path    string
	mu      sync.Mutex
	devices map[string]DeviceState
	dirty   bool
}

func OpenStore(dataDir string) *Store {
	s := &Store{devices: map[string]DeviceState{}}
	if dataDir == "" {
		return s
	}
	s.path = filepath.Join(dataDir, StateFile)
	raw, err := atomicfile.ReadBounded(s.path, maxStateBytes)
	if err != nil {
		return s
	}
	var file stateFile
	if json.Unmarshal(raw, &file) == nil && file.Version == stateFileVersion && file.Devices != nil {
		s.devices = file.Devices
	}
	return s
}

func (s *Store) Get(serial string) DeviceState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.devices[serial]
}

func (s *Store) Put(serial string, state DeviceState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.devices[serial]; !known && len(s.devices) >= maxStateDevices {
		return
	}
	s.devices[serial] = state
	s.dirty = true
}

func (s *Store) Save(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty || s.path == "" {
		return nil
	}
	for serial, state := range s.devices {
		if now.Sub(state.SeenAt) > stateRetention {
			delete(s.devices, serial)
		}
	}
	raw, err := json.Marshal(stateFile{Version: stateFileVersion, Devices: s.devices})
	if err != nil {
		return err
	}
	if err := atomicfile.WritePrivate(s.path, raw); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

func (s *Store) Purge() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices, s.dirty = map[string]DeviceState{}, false
	if s.path == "" {
		return nil
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

type Decision struct {
	Mode   string
	Cursor string
	Due    bool
}

// ADR-0649 ADR-0736
func (st DeviceState) Next(t Target, e Effective, forced bool, now time.Time) Decision {
	cadence := boundary.V1.Budgets.Cadence
	identityChanged := st.SysObjectID != "" && (st.SysObjectID != t.SysObjectID || st.Firmware != t.Firmware)
	surveyFloor := time.Duration(cadence.SurveyFloorDays) * 24 * time.Hour
	resurveyFloor := time.Duration(cadence.ResurveyFloorHours) * time.Hour
	if e.Survey && !now.Before(st.FragileUntil) && now.Sub(st.SurveyRunAt) >= resurveyFloor {
		switch {
		case identityChanged, st.SurveyDoneAt.IsZero() && st.Cursor == "":
			return Decision{Mode: ModeSurvey, Due: true}
		case st.Cursor != "":
			return Decision{Mode: ModeSurvey, Cursor: st.Cursor, Due: true}
		case now.Sub(st.SurveyDoneAt) >= surveyFloor:
			return Decision{Mode: ModeSurvey, Due: true}
		}
	}
	if forced {
		floor := time.Duration(cadence.ForcedReadFloorHours) * time.Hour
		return Decision{Mode: ModeForced, Due: now.Sub(st.ForcedAt) >= floor && now.Sub(st.ReadAt) >= floor}
	}
	return Decision{Mode: ModeRead, Due: now.Sub(st.ReadAt) >= e.Cadence}
}
