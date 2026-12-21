package boundary

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const snmpPort = 161

var ErrPortRefused = errors.New("printer port outside the collection boundary")

type SNMPDial struct {
	Config            snmp.Config
	Guard             Options
	RequestsPerSecond int
}

// ADR-0645
func DialSNMP(d SNMPDial) (*Guard, error) {
	cfg := d.Config
	port := cfg.Port
	if port == 0 {
		port = snmpPort
	}
	if !PortAllowed("udp", cfg.Host, int(port)) {
		portEvent(d.Guard.Mode, "udp", int(port), d.Guard.Observe)
		if d.Guard.Mode == Enforce {
			return nil, ErrPortRefused
		}
	}
	if d.Guard.Mode == Enforce {
		cfg = narrow(cfg, d.RequestsPerSecond)
	}
	sess, err := snmp.Dial(cfg)
	if err != nil {
		return nil, err
	}
	return NewGuard(sess, d.Guard), nil
}

func narrow(cfg snmp.Config, local int) snmp.Config {
	budget := V1.Budgets.Survey
	rps := RequestsPerSecond(budget.RequestsPerSecond, local)
	if pause := time.Second / time.Duration(rps); cfg.RequestPause < pause {
		cfg.RequestPause = pause
	}
	if limit := uint32(budget.MaxRepetitions); cfg.MaxRepetitions == 0 || cfg.MaxRepetitions > limit {
		cfg.MaxRepetitions = limit
	}
	if limit := time.Duration(budget.RequestTimeoutSeconds) * time.Second; cfg.Timeout == 0 || cfg.Timeout > limit {
		cfg.Timeout = limit
	}
	cfg.Retries = min(cfg.Retries, budget.Retries)
	return cfg
}

func PortAllowed(network, host string, port int) bool {
	if portDenied(network, port) {
		return false
	}
	loopback := false
	if address, err := netip.ParseAddr(host); err == nil {
		loopback = address.Unmap().IsLoopback()
	}
	for _, allowed := range V1.PrinterPorts {
		if allowed.Protocol == network && port >= allowed.First && port <= allowed.Last && (!allowed.Loopback || loopback) {
			return true
		}
	}
	return false
}

func portDenied(network string, port int) bool {
	for _, denied := range V1.DeniedPorts {
		if denied.Protocol == network && port >= denied.First && port <= denied.Last {
			return true
		}
	}
	return false
}

type DialContext func(ctx context.Context, network, address string) (net.Conn, error)

// ADR-0645
func GuardPrinterDial(next DialContext) DialContext {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("printer dial %q: %w", address, err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return nil, fmt.Errorf("printer dial %q: %w", address, err)
		}
		proto := transportOf(network)
		if portDenied(proto, port) {
			portEvent(Enforce, proto, port, nil)
			return nil, ErrPortRefused
		}
		if !PortAllowed(proto, host, port) {
			portEvent(Audit, proto, port, nil)
		}
		return next(ctx, network, address)
	}
}

func transportOf(network string) string {
	switch network {
	case "udp", "udp4", "udp6":
		return "udp"
	}
	return "tcp"
}

func portEvent(mode Mode, network string, port int, observe func(Event)) {
	emit(Event{Mode: mode, Op: "dial", Port: network + "/" + strconv.Itoa(port), Verdict: Outside}, observe)
}
