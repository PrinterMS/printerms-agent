package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testPlanID = "sha256:abababababababababababababababababababababababababababababababab"

func TestFetchEvidencePlanUsesTheETagAndTheLedger(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != evidencePlanPath || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("If-None-Match") == `"`+testPlanID+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		switch status {
		case http.StatusOK:
			w.Header().Set("ETag", `"`+testPlanID+`"`)
			_, _ = w.Write([]byte(`{"plan":1}`))
		case http.StatusFound:
			http.Redirect(w, r, "http://192.0.2.1/plan", http.StatusFound)
		case http.StatusRequestEntityTooLarge:
			_, _ = w.Write([]byte(strings.Repeat("x", MaxEvidencePlanBytes+1)))
		default:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(status)
		}
	}))
	defer srv.Close()
	recorder := &fakeRecorder{}
	c := New(srv.URL, "2.1.0", WithHTTPClient(srv.Client()), WithToken("tok"), WithRecorder(recorder))
	raw, etag, err := c.FetchEvidencePlan(context.Background(), "")
	if err != nil || string(raw) != `{"plan":1}` || etag != testPlanID {
		t.Fatalf("plan = %s %s %v", raw, etag, err)
	}
	if len(recorder.events) != 2 || !strings.HasPrefix(recorder.events[0], "request GET /api/v1/dca/evidence-plan") {
		t.Fatalf("ledger = %v", recorder.events)
	}
	if _, _, err := c.FetchEvidencePlan(context.Background(), testPlanID); !errors.Is(err, ErrEvidencePlanUnchanged) {
		t.Fatalf("304 = %v", err)
	}
	for code, want := range map[int]error{http.StatusNotFound: ErrEvidenceOff, http.StatusUnauthorized: ErrUnauthorized} {
		status = code
		if _, _, err := c.FetchEvidencePlan(context.Background(), ""); !errors.Is(err, want) {
			t.Fatalf("%d = %v", code, err)
		}
	}
	status = http.StatusTooManyRequests
	if _, _, err := c.FetchEvidencePlan(context.Background(), ""); RetryAfter(err) == 0 {
		t.Fatalf("429 = %v", err)
	}
	for _, code := range []int{http.StatusFound, http.StatusRequestEntityTooLarge, http.StatusBadGateway} {
		status = code
		if _, _, err := c.FetchEvidencePlan(context.Background(), ""); err == nil {
			t.Fatalf("%d must fail", code)
		}
	}
	if _, _, err := New(srv.URL, "2.1.0").FetchEvidencePlan(context.Background(), ""); err == nil {
		t.Fatal("a plan fetch needs the device token")
	}
	recorder.err = errors.New("ledger down")
	if _, _, err := c.FetchEvidencePlan(context.Background(), ""); err == nil {
		t.Fatal("a required ledger that cannot record stops the request")
	}
}
