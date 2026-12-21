package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

type fakeRecorder struct {
	events []string
	err    error
}

func (r *fakeRecorder) Record(method, path string, body []byte) (func(int, error), error) {
	r.events = append(r.events, "request "+method+" "+path+" "+string(body))
	if r.err != nil {
		return nil, r.err
	}
	return func(status int, err error) {
		r.events = append(r.events, "result "+http.StatusText(status)+" "+errText(err))
	}, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return "error"
}

func TestRecorderSeesEveryBodyBeforeItLeaves(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	recorder := &fakeRecorder{}
	c := New(srv.URL, "2.1.0", WithHTTPClient(srv.Client()), WithToken("device-token"), WithRecorder(recorder))
	if err := c.SendTelemetryRaw(context.Background(), []byte(`{"kind":"counters"}`)); err != nil {
		t.Fatal(err)
	}
	if len(recorder.events) != 2 || recorder.events[0] != `request POST /api/v1/dca/telemetry {"kind":"counters"}` ||
		recorder.events[1] != "result Accepted " || strings.Contains(strings.Join(recorder.events, ""), "device-token") {
		t.Fatalf("events = %q", recorder.events)
	}

	held := &fakeRecorder{err: errors.New("ledger full")}
	c = New(srv.URL, "2.1.0", WithHTTPClient(srv.Client()), WithToken("device-token"), WithRecorder(held))
	if _, err := c.Heartbeat(context.Background(), &proto.AgentHealth{}); err == nil || !strings.Contains(err.Error(), "ledger full") {
		t.Fatalf("a recorder that refuses must hold the request, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("server saw %d requests, want only the recorded one", hits.Load())
	}

	unreachable := &fakeRecorder{}
	c = New("http://127.0.0.1:1", "2.1.0", WithToken("device-token"), WithRecorder(unreachable))
	if err := c.SendTelemetryRaw(context.Background(), []byte(`{}`)); err == nil || len(unreachable.events) != 2 ||
		unreachable.events[1] != "result  error" {
		t.Fatalf("a transport failure is recorded as a result, got %q, %v", unreachable.events, err)
	}
}
