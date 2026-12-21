package updateapproval

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

func TestRequestRoundTrips(t *testing.T) {
	request, err := New("1.12.0", now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := request.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(data, now.Add(time.Hour))
	if err != nil || decoded != request {
		t.Fatalf("decoded %+v, %v", decoded, err)
	}
}

func TestRequestRejectsBadOrStaleContent(t *testing.T) {
	for _, version := range []string{"", "v1.12.0", "1.12", "1.12.0 ", "../1.12.0"} {
		if _, err := New(version, now); err == nil {
			t.Errorf("version %q was accepted", version)
		}
	}
	request, _ := New("1.12.0", now)
	if err := request.Validate(now.Add(MaxAge + time.Second)); !errors.Is(err, ErrExpired) {
		t.Errorf("an old request: %v", err)
	}
	if err := request.Validate(now.Add(-2 * time.Minute)); !errors.Is(err, ErrExpired) {
		t.Errorf("a request from the future: %v", err)
	}
	for name, data := range map[string]string{
		"not json":    "nope",
		"no schema":   `{"target_version":"1.12.0","requested_at":"2026-10-25T12:00:00Z"}`,
		"no time":     `{"schema_version":1,"target_version":"1.12.0"}`,
		"too large":   `{"schema_version":1,"pad":"` + strings.Repeat("x", MaxBytes) + `"}`,
		"bad version": `{"schema_version":1,"target_version":"latest","requested_at":"2026-10-25T12:00:00Z"}`,
	} {
		if _, err := Decode([]byte(data), now); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
