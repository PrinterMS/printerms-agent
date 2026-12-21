package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type walkFakeSession struct {
	serial string
	status int64
	mib    map[string]snmp.PDU
	silent bool
}

var errWalkFakeTimeout = errors.New("request timeout")

func (f *walkFakeSession) Get(oids []string) ([]snmp.PDU, error) {
	if f.silent {
		return nil, errWalkFakeTimeout
	}
	var out []snmp.PDU
	for _, oid := range oids {
		switch oid {
		case snmp.OIDPrtGeneralSerialNumber:
			out = append(out, snmp.StrPDU(oid, f.serial))
		case oidHrPrinterStatus:
			out = append(out, snmp.IntPDU(oid, f.status))
		}
	}
	return out, nil
}

func (f *walkFakeSession) Walk(root string) ([]snmp.PDU, error) {
	if f.silent {
		return nil, errWalkFakeTimeout
	}
	var oids []string
	for oid := range f.mib {
		if strings.HasPrefix(oid+".", root+".") {
			oids = append(oids, oid)
		}
	}
	sort.Strings(oids)
	out := make([]snmp.PDU, 0, len(oids))
	for _, oid := range oids {
		out = append(out, f.mib[oid])
	}
	return out, nil
}

func (f *walkFakeSession) Close() error { return nil }

const walkRequestID = "0123456789abcdef0123456789abcdef"

func walkTestAgent(t *testing.T, session *walkFakeSession) *Agent {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = &config.Config{Support: config.SupportConfig{DeviceWalks: config.DeviceWalksEnabled}}
	a.dialFn = func(*device) (snmp.Session, error) { return session, nil }
	d := &device{serial: "G1234567890", host: "192.0.2.40", manufacturer: "Ricoh", model: "IM C3000", sysObjectID: "1.3.6.1.4.1.367.1.1"}
	a.devices[deviceKey(d.manufacturer, d.serial)] = d
	return a
}

func printerMIB() map[string]snmp.PDU {
	return map[string]snmp.PDU{
		"1.3.6.1.2.1.1.1.0":              snmp.StrPDU("1.3.6.1.2.1.1.1.0", "RICOH IM C3000"),
		"1.3.6.1.2.1.1.5.0":              snmp.StrPDU("1.3.6.1.2.1.1.5.0", "accounting-printer"),
		"1.3.6.1.2.1.43.5.1.1.17.1":      snmp.StrPDU("1.3.6.1.2.1.43.5.1.1.17.1", "G1234567890"),
		"1.3.6.1.2.1.43.10.2.1.4.1.1":    snmp.IntPDU("1.3.6.1.2.1.43.10.2.1.4.1.1", 48210),
		"1.3.6.1.4.1.367.3.2.1.2.19.1.0": snmp.IntPDU("1.3.6.1.4.1.367.3.2.1.2.19.1.0", 48210),
	}
}

func TestPerformDeviceWalkReturnsARedactedFixture(t *testing.T) {
	a := walkTestAgent(t, &walkFakeSession{serial: "G1234567890", status: 3, mib: printerMIB()})

	upload, reason := a.performDeviceWalk(context.Background(), client.RemoteDeviceWalk{
		RequestID: walkRequestID, Serial: "G1234567890", Manufacturer: "ricoh",
	})

	if reason != "" {
		t.Fatalf("reason = %q, want a walk", reason)
	}
	raw, err := json.Marshal(upload.Fixture)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "G1234567890") || strings.Contains(text, "accounting-printer") || !strings.Contains(text, "SANITIZED-1") {
		t.Fatalf("fixture leaks identity or lacks redaction: %s", text)
	}
	if !strings.Contains(text, `"level":"field"`) || !strings.Contains(text, "1.3.6.1.4.1.367.3.2.1.2.19.1.0") {
		t.Fatalf("fixture misses field level or the vendor counter: %s", text)
	}
}

func TestPerformDeviceWalkRefusesUnsafeOrUnknownRequests(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(a *Agent, s *walkFakeSession) client.RemoteDeviceWalk
		reason string
	}{
		{"local policy", func(a *Agent, _ *walkFakeSession) client.RemoteDeviceWalk {
			a.cfg.Support.DeviceWalks = config.DeviceWalksDisabled
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}
		}, walkFailDisabled},
		{"unknown printer", func(*Agent, *walkFakeSession) client.RemoteDeviceWalk {
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "OTHER"}
		}, walkFailDeviceNotFound},
		{"other manufacturer with the same serial", func(*Agent, *walkFakeSession) client.RemoteDeviceWalk {
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890", Manufacturer: "HP"}
		}, walkFailDeviceNotFound},
		{"different device at the address", func(_ *Agent, s *walkFakeSession) client.RemoteDeviceWalk {
			s.serial = "REPLACED"
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}
		}, walkFailIdentityMismatch},
		{"printing", func(_ *Agent, s *walkFakeSession) client.RemoteDeviceWalk {
			s.status = 4
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}
		}, walkRetryLater},
		{"printer does not answer", func(_ *Agent, s *walkFakeSession) client.RemoteDeviceWalk {
			s.silent = true
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}
		}, walkRetryLater},
		{"empty device", func(_ *Agent, s *walkFakeSession) client.RemoteDeviceWalk {
			s.mib = map[string]snmp.PDU{}
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}
		}, walkFailNothingCollected},
		{"standby node", func(a *Agent, _ *walkFakeSession) client.RemoteDeviceWalk {
			a.role = roleStandby
			return client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}
		}, walkFailStandby},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := &walkFakeSession{serial: "G1234567890", status: 3, mib: printerMIB()}
			a := walkTestAgent(t, session)
			request := tc.mutate(a, session)

			_, reason := a.performDeviceWalk(context.Background(), request)

			if reason != tc.reason {
				t.Fatalf("reason = %q, want %q", reason, tc.reason)
			}
		})
	}
}

func TestStartDeviceWalksUploadsOnceAndReportsFailures(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		raw, _ := io.ReadAll(r.Body)
		paths = append(paths, r.URL.Path)
		bodies[r.URL.Path] = string(raw)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	a := walkTestAgent(t, &walkFakeSession{serial: "G1234567890", status: 3, mib: printerMIB()})
	a.client = client.New(srv.URL, "1.8.0", client.WithToken("device-token"))
	wait := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if a.deviceWalks.running.TryLock() {
				a.deviceWalks.running.Unlock()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("device walk did not finish")
	}

	a.startDeviceWalks(context.Background(), []client.RemoteDeviceWalk{{RequestID: "not-hex", Serial: "G1234567890"}})
	a.startDeviceWalks(context.Background(), []client.RemoteDeviceWalk{{RequestID: walkRequestID, Serial: "G1234567890"}})
	wait()
	a.startDeviceWalks(context.Background(), []client.RemoteDeviceWalk{{RequestID: walkRequestID, Serial: "G1234567890"}})
	wait()
	missing := "fedcba9876543210fedcba9876543210"
	a.startDeviceWalks(context.Background(), []client.RemoteDeviceWalk{{RequestID: missing, Serial: "NOPE"}})
	wait()

	mu.Lock()
	defer mu.Unlock()
	want := []string{"/api/v1/dca/device-walks/" + walkRequestID, "/api/v1/dca/device-walks/" + missing + "/failure"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("requests = %v, want %v (one upload, no repeat, one failure report)", paths, want)
	}
	if !strings.Contains(bodies[want[0]], `"agent_version":"1.8.0"`) || !strings.Contains(bodies[want[1]], `"device_not_found"`) {
		t.Fatalf("bodies = %v", bodies)
	}
}

func TestHeartbeatAdvertisesDeviceWalksOnlyWhenLocalPolicyAllows(t *testing.T) {
	a := walkTestAgent(t, &walkFakeSession{})
	if got := a.heartbeatHealth().DeviceWalkProtocol; got != deviceWalkProtocol {
		t.Fatalf("enabled device_walk_protocol = %d, want %d", got, deviceWalkProtocol)
	}
	a.cfg.Support.DeviceWalks = config.DeviceWalksDisabled
	if got := a.heartbeatHealth().DeviceWalkProtocol; got != 0 {
		t.Fatalf("disabled device_walk_protocol = %d, want 0", got)
	}
}

func TestRunDeviceWalkRetriesASleepingPrinterOnRedelivery(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	session := &walkFakeSession{serial: "G1234567890", status: 3, mib: printerMIB(), silent: true}
	a := walkTestAgent(t, session)
	a.client = client.New(srv.URL, "1.12.0", client.WithToken("device-token"))
	request := client.RemoteDeviceWalk{RequestID: walkRequestID, Serial: "G1234567890"}

	a.runDeviceWalk(context.Background(), request)

	mu.Lock()
	reported := len(paths)
	mu.Unlock()
	if reported != 0 || a.deviceWalks.done(walkRequestID) {
		t.Fatalf("sleeping printer: requests = %v, done = %v; want nothing reported and the request kept open",
			paths, a.deviceWalks.done(walkRequestID))
	}

	session.silent = false
	a.runDeviceWalk(context.Background(), request)

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "/api/v1/dca/device-walks/"+walkRequestID || !a.deviceWalks.done(walkRequestID) {
		t.Fatalf("awake printer: requests = %v; want one upload", paths)
	}
}
