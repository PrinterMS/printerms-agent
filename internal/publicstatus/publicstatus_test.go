package publicstatus

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validStatus() Status {
	at := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	return Status{
		SchemaVersion: SchemaVersion, UpdatedAt: at, AgentVersion: "1.11.0", Role: RoleActive,
		HeartbeatIntervalSeconds: 300, LastHeartbeatAt: &at, LastAttemptAt: &at, Printers: 12,
		Discovery: "complete", UpdateMode: "approval",
		Update: &Update{State: "blocked_by_policy", TargetVersion: "1.12.0", Detail: "approval_required"},
	}
}

func TestWriteAndReadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "AgentStatus", "status.json")
	raw, err := Encode(validStatus())
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	if err := Write(path, raw); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	got, err := Decode(stored)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	want := validStatus()
	if got.AgentVersion != want.AgentVersion || got.Role != want.Role || got.Printers != want.Printers ||
		!got.LastHeartbeatAt.Equal(*want.LastHeartbeatAt) || got.Update == nil || *got.Update != *want.Update {
		t.Fatalf("Decode() = %+v, want %+v", got, want)
	}
}

func TestDecodeIgnoresFieldsFromANewerAgent(t *testing.T) {
	raw, err := Encode(validStatus())
	if err != nil {
		t.Fatal(err)
	}
	newer := strings.Replace(string(raw), `"schema_version":1`, `"schema_version":2,"future_field":{"x":1}`, 1)
	got, err := Decode([]byte(newer))
	if err != nil {
		t.Fatalf("Decode() of a newer schema error = %v", err)
	}
	if got.SchemaVersion != 2 || got.Printers != 12 {
		t.Fatalf("Decode() = %+v", got)
	}
}

func TestEncodeRejectsFreeText(t *testing.T) {
	cases := map[string]func(*Status){
		"missing version": func(s *Status) { s.AgentVersion = "" },
		"text version":    func(s *Status) { s.AgentVersion = "1.0.0 see https://example.test" },
		"unknown role":    func(s *Status) { s.Role = "primary" },
		"text discovery":  func(s *Status) { s.Discovery = "failed: dial 10.0.0.5" },
		"text update":     func(s *Status) { s.Update.Detail = "token abc rejected" },
		"bad target":      func(s *Status) { s.Update.TargetVersion = "latest" },
		"negative count":  func(s *Status) { s.Printers = -1 },
		"no time":         func(s *Status) { s.UpdatedAt = time.Time{} },
		"no schema":       func(s *Status) { s.SchemaVersion = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			status := validStatus()
			mutate(&status)
			if _, err := Encode(status); err == nil {
				t.Fatal("Encode() accepted an invalid status")
			}
		})
	}
}

func TestDecodeRejectsOversizedAndMalformedFiles(t *testing.T) {
	if _, err := Decode([]byte(strings.Repeat(" ", MaxBytes+1))); err == nil {
		t.Fatal("Decode() accepted an oversized file")
	}
	if _, err := Decode([]byte(`{"schema_version":1,`)); err == nil {
		t.Fatal("Decode() accepted malformed JSON")
	}
}
