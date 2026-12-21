package snmp

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	fallbackTestTimeout = 250 * time.Millisecond
	fallbackTestV3User  = "reader"
	fallbackTestEngine  = "\x80\x00\x1f\x88\x04test"
)

type udpAgent struct {
	mu       sync.Mutex
	requests []gosnmp.PDUType
	port     uint16
}

func startUDPAgent(t *testing.T, version Version, reply func(*gosnmp.SnmpPacket) *gosnmp.SnmpPacket) *udpAgent {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("not a UDP address")
	}
	agent := &udpAgent{port: uint16(addr.Port)}
	codec := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	switch version {
	case V1:
		codec.Version = gosnmp.Version1
	case V3:
		codec.Version = gosnmp.Version3
		codec.SecurityModel = gosnmp.UserSecurityModel
		codec.SecurityParameters = &gosnmp.UsmSecurityParameters{UserName: fallbackTestV3User}
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := codec.SnmpDecodePacket(buf[:n])
			if err != nil {
				t.Errorf("decode request: %v", err)
				return
			}
			agent.mu.Lock()
			agent.requests = append(agent.requests, req.PDUType)
			agent.mu.Unlock()
			if reply == nil {
				continue
			}
			var res *gosnmp.SnmpPacket
			pduType := gosnmp.GetResponse
			if version == V3 && len(req.Variables) == 0 {
				pduType = gosnmp.Report
				res = &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.6.3.15.1.1.4.0", Type: gosnmp.Counter32, Value: uint32(1)},
				}}
			} else if res = reply(req); res == nil {
				continue
			}
			res.Version, res.Community, res.RequestID = req.Version, req.Community, req.RequestID
			res.PDUType = pduType
			if version == V3 {
				res.MsgID, res.MsgFlags, res.SecurityModel = req.MsgID, gosnmp.NoAuthNoPriv, gosnmp.UserSecurityModel
				res.MsgMaxSize, res.ContextEngineID = 65507, fallbackTestEngine
				res.SecurityParameters = &gosnmp.UsmSecurityParameters{
					UserName: fallbackTestV3User, AuthoritativeEngineID: fallbackTestEngine,
					AuthoritativeEngineBoots: 1, AuthoritativeEngineTime: 1,
				}
			}
			raw, err := res.MarshalMsg()
			if err != nil {
				t.Errorf("encode response: %v", err)
				return
			}
			if _, err := conn.WriteTo(raw, peer); err != nil {
				return
			}
		}
	}()
	return agent
}

func (a *udpAgent) seen() []gosnmp.PDUType {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.requests)
}

func (a *udpAgent) dial(ctx context.Context, t *testing.T, version Version) *GoSNMPSession {
	t.Helper()
	cfg := Config{Context: ctx, Host: "127.0.0.1", Port: a.port, Version: version, Timeout: fallbackTestTimeout}
	if version == V3 {
		cfg.V3 = &V3Credentials{Username: fallbackTestV3User}
	}
	sess, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func TestV1GetFetchesEachOIDIndividually(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.1.1.0", "1.3.6.1.4.1.1.2.0", "1.3.6.1.4.1.1.3.0", "1.3.6.1.4.1.1.4.0"}
	for name, batched := range map[string]struct {
		status gosnmp.SNMPError
		index  uint8
	}{
		"tooBig":                   {status: gosnmp.TooBig},
		"genErr":                   {status: gosnmp.GenErr},
		"noSuchName index 0":       {status: gosnmp.NoSuchName},
		"noSuchName index too big": {status: gosnmp.NoSuchName, index: 99},
	} {
		t.Run(name, func(t *testing.T) {
			agent := startUDPAgent(t, V1, func(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
				res := &gosnmp.SnmpPacket{Variables: req.Variables}
				switch {
				case len(req.Variables) > 1:
					res.Error, res.ErrorIndex = batched.status, batched.index
				case req.Variables[0].Name == "."+oids[1]:
					res.Error = gosnmp.NoSuchName
				default:
					res.Variables = []gosnmp.SnmpPDU{{Name: req.Variables[0].Name, Type: gosnmp.Integer, Value: 7}}
				}
				return res
			})
			pdus, err := agent.dial(context.Background(), t, V1).Get(oids)
			if err != nil {
				t.Fatalf("Get = %v", err)
			}
			var got []string
			for _, p := range pdus {
				got = append(got, p.OID)
			}
			if want := []string{"." + oids[0], "." + oids[2], "." + oids[3]}; !slices.Equal(got, want) {
				t.Fatalf("got %v, want every supported value %v", got, want)
			}
			if n := len(agent.seen()); n != len(oids) {
				t.Fatalf("requests = %d, want one per OID", n)
			}
		})
	}
}

func TestV1GetFailuresStayErrors(t *testing.T) {
	oids := []string{"1.3.6.1.4.1.1.1.0", "1.3.6.1.4.1.1.2.0", "1.3.6.1.4.1.1.3.0"}
	for _, tc := range []struct {
		name     string
		answered int
		status   gosnmp.SNMPError
		requests int
	}{
		{name: "silent device", requests: 1},
		{name: "timeout after an answer", answered: 1, requests: 2},
		{name: "genErr", answered: 1, status: gosnmp.GenErr, requests: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			agent := startUDPAgent(t, V1, func(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
				calls++
				if calls <= tc.answered {
					return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{{Name: req.Variables[0].Name, Type: gosnmp.Integer, Value: 7}}}
				}
				if tc.status != gosnmp.NoError {
					return &gosnmp.SnmpPacket{Error: tc.status, Variables: req.Variables}
				}
				return nil
			})
			pdus, err := agent.dial(context.Background(), t, V1).Get(oids)
			if err == nil || len(pdus) != 0 || errors.Is(err, ErrNoResponse) {
				t.Fatalf("pdus=%v err=%v, want an ordinary error", pdus, err)
			}
			if n := len(agent.seen()); n != tc.requests {
				t.Fatalf("requests = %d, want %d: no further OID after the first failure", n, tc.requests)
			}
		})
	}
}

func TestWalkFallsBackToGetNextWhenBulkIsIgnored(t *testing.T) {
	const root = "1.3.6.1.4.1.1.5"
	for _, version := range []Version{V2c, V3} {
		for name, getFirst := range map[string]string{
			"first request":         "",
			"after an answered GET": OIDSysDescr,
			"after a dropped GET":   OIDPrtGeneralSerialNumber,
		} {
			t.Run(string(version)+"/"+name, func(t *testing.T) {
				agent := startUDPAgent(t, version, func(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
					oid := req.Variables[0].Name
					value := gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 7}
					switch req.PDUType {
					case gosnmp.GetBulkRequest:
						return nil
					case gosnmp.GetRequest:
						if oid == "."+OIDPrtGeneralSerialNumber {
							return nil
						}
					case gosnmp.GetNextRequest:
						switch oid {
						case "." + root:
							value.Name += ".1"
						case "." + root + ".1":
							value.Name = "." + root + ".2"
						default:
							value = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView}
						}
					}
					return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{value}}
				})
				sess := agent.dial(context.Background(), t, version)
				if getFirst != "" {
					_, err := sess.Get([]string{getFirst})
					if dropped := getFirst == OIDPrtGeneralSerialNumber; dropped != (err != nil) {
						t.Fatalf("first GET = %v", err)
					}
				}
				pdus, err := sess.Walk(root)
				if err != nil || len(pdus) != 2 || pdus[0].OID != "."+root+".1" || pdus[1].OID != "."+root+".2" {
					t.Fatalf("walk = %v, %v; want both rows via GETNEXT", pdus, err)
				}
				if sess.silentErr != nil {
					t.Fatalf("session marked silent: %v", sess.silentErr)
				}
				if _, err := sess.Get([]string{OIDSysDescr}); err != nil {
					t.Fatalf("GET after the walk = %v", err)
				}
			})
		}
	}
}

func TestWalkCancelledDuringBulkDoesNotFallBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := startUDPAgent(t, V2c, func(*gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
		cancel()
		return nil
	})
	sess := agent.dial(ctx, t, V2c)
	if _, err := sess.Walk("1.3.6.1.4.1.1.5"); !errors.Is(err, context.Canceled) {
		t.Fatalf("walk = %v, want context.Canceled", err)
	}
	if got := agent.seen(); !slices.Equal(got, []gosnmp.PDUType{gosnmp.GetBulkRequest}) || sess.silentErr != nil {
		t.Fatalf("requests=%v silent=%v, want only the GETBULK", got, sess.silentErr)
	}
}

// ADR-0117
func TestDeadDeviceIsConfirmedOnlyWhenAnotherRequestFollows(t *testing.T) {
	get := func(oids ...string) func(*GoSNMPSession) error {
		return func(s *GoSNMPSession) error { _, err := s.Get(oids); return err }
	}
	walk := func(s *GoSNMPSession) error { _, err := s.Walk(OIDPrtGeneralSerialNumberColumn); return err }
	for _, version := range []Version{V1, V2c, V3} {
		walkRequests := 2
		if version == V1 {
			walkRequests = 1
		}
		for firstName, first := range map[string]struct {
			run       func(*GoSNMPSession) error
			requests  int
			universal bool
		}{
			"serial GET":      {run: get(OIDPrtGeneralSerialNumber), requests: 1},
			"mixed GET":       {run: get(OIDSysDescr, OIDSysObjectID), requests: 1},
			"walk":            {run: walk, requests: walkRequests},
			"sysObjectID GET": {run: get(OIDSysObjectID), requests: 1, universal: true},
			"sysUpTime GET":   {run: get(OIDSysUpTime), requests: 1, universal: true},
		} {
			for nextName, next := range map[string]func(*GoSNMPSession) error{
				"close":                nil,
				"then GET":             get(OIDSysDescr),
				"then sysObjectID GET": get(OIDSysObjectID),
				"then walk":            walk,
			} {
				t.Run(string(version)+"/"+firstName+"/"+nextName, func(t *testing.T) {
					t.Parallel()
					agent := startUDPAgent(t, version, nil)
					sess := agent.dial(context.Background(), t, version)
					if err := first.run(sess); err == nil || errors.Is(err, ErrNoResponse) != first.universal {
						t.Fatalf("first request = %v, want a timeout (silent %v)", err, first.universal)
					}
					want := first.requests
					if next == nil {
						if err := sess.Close(); err != nil {
							t.Fatal(err)
						}
					} else {
						if !first.universal {
							want++
						}
						for range 3 {
							if err := next(sess); !errors.Is(err, ErrNoResponse) {
								t.Fatalf("next request = %v, want ErrNoResponse", err)
							}
						}
					}
					got := agent.seen()
					if len(got) != want {
						t.Fatalf("requests = %v, want %d", got, want)
					}
					if next != nil && got[len(got)-1] != gosnmp.GetRequest {
						t.Fatalf("requests = %v, want the confirmation GET last", got)
					}
				})
			}
		}
	}
}

func TestErrorStatusCountsAsAnAnswer(t *testing.T) {
	for _, version := range []Version{V1, V2c, V3} {
		t.Run(string(version), func(t *testing.T) {
			calls := 0
			agent := startUDPAgent(t, version, func(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
				calls++
				if calls > 1 {
					return nil
				}
				return &gosnmp.SnmpPacket{Error: gosnmp.GenErr, Variables: req.Variables}
			})
			sess := agent.dial(context.Background(), t, version)
			if _, err := sess.Get([]string{OIDSysDescr}); err == nil || errors.Is(err, ErrNoResponse) {
				t.Fatalf("error status = %v, want an ordinary error", err)
			}
			for range 2 {
				if _, err := sess.Get([]string{OIDSysDescr}); err == nil || errors.Is(err, ErrNoResponse) || sess.silentErr != nil {
					t.Fatalf("timeout after an error status = %v (silent %v), want an ordinary error", err, sess.silentErr)
				}
			}
			want := 3
			if version == V3 {
				want++
			}
			if n := len(agent.seen()); n != want {
				t.Fatalf("requests = %d, want %d", n, want)
			}
		})
	}
}

func TestDroppedOIDDoesNotSilenceADeviceThatAnswers(t *testing.T) {
	vendorOID := VendorSerialOIDs("Ricoh")[0]
	for _, version := range []Version{V1, V2c, V3} {
		for name, confirmation := range map[string]gosnmp.SNMPError{
			"value":        gosnmp.NoError,
			"error status": gosnmp.GenErr,
		} {
			for lookup, first := range map[string]func(*GoSNMPSession) error{
				"GET": func(s *GoSNMPSession) error { _, err := s.Get([]string{OIDPrtGeneralSerialNumber}); return err },
				"walk": func(s *GoSNMPSession) error {
					_, err := s.Walk(OIDPrtGeneralSerialNumberColumn)
					return err
				},
			} {
				t.Run(string(version)+"/"+name+"/"+lookup, func(t *testing.T) {
					confirmations := make(chan struct{}, 8)
					agent := startUDPAgent(t, version, func(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
						if req.PDUType != gosnmp.GetRequest {
							return nil
						}
						switch req.Variables[0].Name {
						case "." + OIDSysUpTime:
							confirmations <- struct{}{}
							if confirmation != gosnmp.NoError {
								return &gosnmp.SnmpPacket{Error: confirmation, Variables: req.Variables}
							}
							return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
								{Name: "." + OIDSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(4200)},
							}}
						case "." + vendorOID:
							return &gosnmp.SnmpPacket{Variables: []gosnmp.SnmpPDU{
								{Name: "." + vendorOID, Type: gosnmp.OctetString, Value: []byte("SN-12345")},
							}}
						}
						return nil
					})
					sess := agent.dial(context.Background(), t, version)
					if err := first(sess); err == nil || errors.Is(err, ErrNoResponse) {
						t.Fatalf("dropped request = %v, want an ordinary timeout", err)
					}
					if n := len(confirmations); n != 0 {
						t.Fatalf("confirmations before another request = %d, want none", n)
					}
					for range 2 {
						if got := CollectDefinedSerial(sess, []string{vendorOID}); got != "SN-12345" {
							t.Fatalf("vendor serial = %q, want it read after the dropped request", got)
						}
					}
					if n := len(confirmations); n != 1 {
						t.Fatalf("confirmations = %d, want 1", n)
					}
				})
			}
		}
	}
}

func TestCancellationNeverConfirms(t *testing.T) {
	for name, tc := range map[string]struct {
		cancelAt int
		requests int
	}{
		"during the request":      {cancelAt: 1, requests: 1},
		"before the next request": {cancelAt: 0, requests: 1},
		"during the confirmation": {cancelAt: 2, requests: 2},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			agent := startUDPAgent(t, V2c, func(*gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
				if calls++; calls == tc.cancelAt {
					cancel()
				}
				return nil
			})
			sess := agent.dial(ctx, t, V2c)
			if _, err := sess.Get([]string{OIDPrtGeneralSerialNumber}); err == nil || errors.Is(err, ErrNoResponse) {
				t.Fatalf("first GET = %v, want an ordinary error", err)
			}
			if tc.cancelAt == 0 {
				cancel()
			}
			if _, err := sess.Get([]string{OIDSysDescr}); !errors.Is(err, context.Canceled) {
				t.Fatalf("next GET = %v, want context.Canceled", err)
			}
			if n := len(agent.seen()); n != tc.requests || sess.silentErr != nil {
				t.Fatalf("requests=%d silent=%v, want %d and not silent", n, sess.silentErr, tc.requests)
			}
		})
	}
}
