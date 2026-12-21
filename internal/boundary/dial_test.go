package boundary

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestOnlyListedPrinterPortsAreAllowed(t *testing.T) {
	cases := []struct {
		network, host string
		port          int
		want          bool
	}{
		{"udp", "192.0.2.10", 161, true},
		{"tcp", "192.0.2.10", 631, true},
		{"tcp", "127.0.0.1", 60001, true},
		{"tcp", "192.0.2.10", 60001, false},
		{"tcp", "192.0.2.10", 9100, false},
		{"tcp", "192.0.2.10", 80, false},
		{"udp", "192.0.2.10", 162, false},
	}
	for _, c := range cases {
		if got := PortAllowed(c.network, c.host, c.port); got != c.want {
			t.Errorf("PortAllowed(%s %s:%d) = %v, want %v", c.network, c.host, c.port, got, c.want)
		}
	}
}

func TestPrinterDialRefusesTheRawPrintPortAndAuditsTheRest(t *testing.T) {
	calls := 0
	next := func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("not dialled in tests")
	}
	var reported []Event
	SetReporter(func(e Event) { reported = append(reported, e) })
	defer SetReporter(nil)
	dial := GuardPrinterDial(next)
	if _, err := dial(context.Background(), "tcp", "192.0.2.10:9100"); !errors.Is(err, ErrPortRefused) || calls != 0 {
		t.Fatalf("9100 dial error = %v after %d calls", err, calls)
	}
	if _, err := dial(context.Background(), "tcp", "192.0.2.10:8631"); err == nil || calls != 1 {
		t.Fatalf("a port that is neither listed nor denied is still dialled in audit mode, calls = %d", calls)
	}
	want := []Event{
		{Mode: Enforce, Op: "dial", Port: "tcp/9100", Verdict: Outside},
		{Mode: Audit, Op: "dial", Port: "tcp/8631", Verdict: Outside},
	}
	if !reflect.DeepEqual(reported, want) {
		t.Fatalf("reported = %+v, want %+v", reported, want)
	}
	if _, err := dial(context.Background(), "tcp", "192.0.2.10:631"); err == nil || calls != 2 {
		t.Fatal("IPP must be dialled")
	}
	for _, bad := range []string{"192.0.2.10", "192.0.2.10:x"} {
		if _, err := dial(context.Background(), "tcp", bad); err == nil || calls != 2 {
			t.Fatalf("malformed address %q was dialled", bad)
		}
	}
}

func TestEnforcedSNMPDialNarrowsTheSession(t *testing.T) {
	cfg := narrow(snmp.Config{MaxRepetitions: 15, Timeout: 5 * time.Second, Retries: 3, RequestPause: 20 * time.Millisecond}, 4)
	if cfg.MaxRepetitions != 10 || cfg.Timeout != 2*time.Second || cfg.Retries != 1 || cfg.RequestPause != 250*time.Millisecond {
		t.Fatalf("narrow = %+v", cfg)
	}
	cfg = narrow(snmp.Config{RequestPause: time.Second}, 0)
	if cfg.RequestPause != time.Second || cfg.MaxRepetitions != 10 || cfg.Timeout != 2*time.Second {
		t.Fatalf("narrow kept a slower local pause wrongly: %+v", cfg)
	}
	if _, err := DialSNMP(SNMPDial{Config: snmp.Config{Host: "192.0.2.10", Port: 1161}, Guard: Options{Mode: Enforce, Observe: func(Event) {}}}); !errors.Is(err, ErrPortRefused) {
		t.Fatalf("enforced dial to an unlisted port error = %v", err)
	}
}

func TestAuditSNMPDialWrapsTheRealSession(t *testing.T) {
	guard, err := DialSNMP(SNMPDial{Config: snmp.Config{Host: "127.0.0.1", Port: 1161, Timeout: 50 * time.Millisecond}, Guard: Options{Mode: Audit, Observe: func(Event) {}}})
	if err != nil {
		t.Fatalf("audit dial error = %v", err)
	}
	defer func() { _ = guard.Close() }()
	if guard.mode != Audit {
		t.Fatal("audit dial built an enforce guard")
	}
}
