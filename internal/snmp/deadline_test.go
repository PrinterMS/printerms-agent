package snmp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSessionDeadlineBoundsUnresponsivePrinterAndRetries(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	port := listener.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	session, err := Dial(Config{Context: ctx, Host: "127.0.0.1", Port: uint16(port), Version: V2c, Timeout: 10 * time.Second, Retries: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	start := time.Now()
	_, err = session.Get([]string{OIDSysDescr})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("lease deadline ignored: %s", elapsed)
	}
}

func TestSessionCancelledBeforeDialNeverConnects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Dial(Config{Context: ctx, Host: "127.0.0.1", Version: V2c})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled dial: %v", err)
	}
}

func TestCancellationInterruptsInFlightSNMPOperations(t *testing.T) {
	operations := []struct {
		name string
		run  func(*GoSNMPSession) error
	}{
		{"get", func(s *GoSNMPSession) error { _, err := s.Get([]string{OIDSysDescr, OIDSysObjectID}); return err }},
		{"walk", func(s *GoSNMPSession) error { _, err := s.Walk("1.3.6.1.2.1.43"); return err }},
	}
	for _, version := range []Version{V1, V2c} {
		for _, operation := range operations {
			t.Run(string(version)+"/"+operation.name, func(t *testing.T) {
				sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = sink.Close() }()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				session, err := Dial(Config{Context: ctx, Host: "127.0.0.1", Port: uint16(sink.LocalAddr().(*net.UDPAddr).Port), Version: version, Timeout: 30 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = session.Close() }()
				finished := make(chan error, 1)
				go func() { finished <- operation.run(session) }()
				if err := sink.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, _, err := sink.ReadFrom(make([]byte, 4096)); err != nil {
					t.Fatalf("request never reached the UDP socket: %v", err)
				}
				cancel()
				select {
				case err := <-finished:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("cancellation error lost: %v", err)
					}
				case <-time.After(time.Second):
					t.Fatal("cancelled operation still waits for its transport timeout")
				}
				if err := session.Close(); err != nil {
					t.Fatalf("close after cancellation is not idempotent: %v", err)
				}
			})
		}
	}
}
