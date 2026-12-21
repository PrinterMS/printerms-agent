package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/evidence"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

const evidenceTestPlanID = "sha256:abababababababababababababababababababababababababababababababab"

func evidenceAgent(t *testing.T, on bool) *Agent {
	t.Helper()
	a := newTestAgent(t)
	a.cfg = config.Bare()
	a.cfg.DataDir = t.TempDir()
	a.cfg.IPP.Disabled = true
	a.role = roleActive
	a.initEvidence(nil)
	a.evidence.on = on
	fixture, err := snmpfixture.Load("../snmp/testdata/corpus/kyocera_taskalfa_3253ci_synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	a.dialFn = func(*device) (snmp.Session, error) { return snmpfixture.NewSession(fixture) }
	d := &device{serial: "SANITIZED-KYOCERA-3253CI", host: "192.0.2.10", manufacturer: "Kyocera", model: "TASKalfa 3253ci",
		sysObjectID: "1.3.6.1.4.1.1347.41", version: snmp.V2c, community: "public", snmpAvailable: true}
	a.devices[d.serial] = d
	return a
}

func waitEvidence(t *testing.T, a *Agent) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for a.evidence.running.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the evidence pass did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func queuedEvidence(t *testing.T, a *Agent) []evidence.Reading {
	t.Helper()
	items, err := a.queue.PendingEvidence(0, math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	var out []evidence.Reading
	for _, item := range items {
		var batch proto.TelemetryBatch
		if err := json.Unmarshal(item.Payload, &batch); err != nil || batch.Kind != proto.KindEvidence {
			t.Fatalf("queued evidence = %s, %v", item.Payload, err)
		}
		for _, raw := range batch.Evidence {
			var reading evidence.Reading
			if err := json.Unmarshal(raw, &reading); err != nil {
				t.Fatal(err)
			}
			out = append(out, reading)
		}
	}
	return out
}

func legacyCounters(t *testing.T, a *Agent) string {
	t.Helper()
	var out []proto.CounterReading
	for _, b := range queuedBatches(t, a) {
		if b.Kind == proto.KindCounters {
			for _, r := range b.Counters {
				r.CapturedAt = time.Time{}
				out = append(out, r)
			}
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLegacyCountersStayByteIdenticalWhenEvidenceIsOn(t *testing.T) {
	off := evidenceAgent(t, false)
	off.pollCountersFor(context.Background(), off.snapshotDevices(), true)
	waitEvidence(t, off)
	on := evidenceAgent(t, true)
	on.pollCountersFor(context.Background(), on.snapshotDevices(), true)
	waitEvidence(t, on)
	if legacyCounters(t, off) != legacyCounters(t, on) || legacyCounters(t, on) == "null" {
		t.Fatalf("legacy counters changed\noff %s\n on %s", legacyCounters(t, off), legacyCounters(t, on))
	}
	if got := queuedEvidence(t, off); len(got) != 0 {
		t.Fatalf("evidence stays off until the server switches it on: %+v", got)
	}
	readings := queuedEvidence(t, on)
	if len(readings) != 1 || readings[0].Mode != evidence.ModeSurvey || readings[0].Device.IP != "192.0.2.10" ||
		readings[0].Manifest != evidence.ManifestDigest || len(readings[0].Snapshot.SNMP) == 0 {
		t.Fatalf("readings = %+v", readings)
	}
	state := on.evidence.store.Get(deviceKey("Kyocera", "SANITIZED-KYOCERA-3253CI"))
	if state.SurveyDoneAt.IsZero() || state.SysObjectID != "1.3.6.1.4.1.1347.41" {
		t.Fatalf("state = %+v", state)
	}
	on.pollCountersFor(context.Background(), on.snapshotDevices(), false)
	waitEvidence(t, on)
	if got := queuedEvidence(t, on); len(got) != 1 {
		t.Fatalf("a read is not due again within the cadence: %d readings", len(got))
	}
}

func TestEvidenceRunsWithoutTheLegacyCounterBatch(t *testing.T) {
	for name, policy := range map[string]collectionPolicy{
		"legacy counters off": {legacyCountersDisabled: true},
		"counter tier off":    {countersDisabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			a := evidenceAgent(t, true)
			a.collectionPolicy = policy
			a.cfg.Collection.ReportPrinterAddress = new(bool)
			a.pollCountersFor(context.Background(), a.snapshotDevices(), true)
			waitEvidence(t, a)
			for _, b := range queuedBatches(t, a) {
				if b.Kind == proto.KindCounters {
					t.Fatalf("the legacy counters batch must not be queued: %+v", b)
				}
			}
			readings := queuedEvidence(t, a)
			if len(readings) != 1 || readings[0].Device.IP != "" {
				t.Fatalf("evidence continues and honours report_printer_address: %+v", readings)
			}
			if !a.countersOrEvidence() {
				t.Fatal("the counter schedule keeps running for evidence")
			}
		})
	}
	a := evidenceAgent(t, false)
	a.collectionPolicy = collectionPolicy{countersDisabled: true}
	if a.countersOrEvidence() {
		t.Fatal("with both off nothing is polled")
	}
	if !normalizeRemoteCollection(client.RemoteCollection{LegacyCounters: new(bool)}).legacyCountersDisabled {
		t.Fatal("legacy_counters=false narrows the counter batch")
	}
}

func TestEvidenceSwitchAppliesThePlanAndPurgesWhenTurnedOff(t *testing.T) {
	a := evidenceAgent(t, false)
	var fetches []string
	served := ""
	plan := strings.ReplaceAll(`{"plan":1,"id":"ID","expires_at":"2099-01-01T00:00:00Z","default":{"cadence_hours":48,"survey":"allow","channels":["snmp","web"]},"families":[],"devices":[]}`,
		"ID", evidenceTestPlanID)
	var fetchErr error
	a.evidence.fetch = func(_ context.Context, etag string) ([]byte, string, error) {
		fetches = append(fetches, etag)
		if fetchErr != nil {
			return nil, "", fetchErr
		}
		return []byte(plan), served, nil
	}
	ctx := context.Background()
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true, EvidencePlanDigest: evidenceTestPlanID})
	if !a.evidenceOn() || a.evidencePlan(time.Now()).ID != evidenceTestPlanID || len(fetches) != 1 {
		t.Fatalf("plan = %+v, fetches %v", a.evidencePlan(time.Now()), fetches)
	}
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true, EvidencePlanDigest: evidenceTestPlanID})
	if len(fetches) != 1 {
		t.Fatal("an unchanged digest is not fetched again")
	}
	health := &proto.AgentHealth{CollectionChannels: []string{"snmp"}}
	a.reportEvidence(health)
	if health.EvidenceProtocol != evidence.Protocol || health.EvidencePlanID != evidenceTestPlanID || *health.EvidencePlanRejected != 0 || *health.EvidenceOutboxFull {
		t.Fatalf("health = %+v", health)
	}
	other := "sha256:" + strings.Repeat("cd", 32)
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true, EvidencePlanDigest: other})
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true, EvidencePlanDigest: other})
	if a.evidencePlan(time.Now()).ID != "" || len(fetches) != 2 || fetches[1] != evidenceTestPlanID {
		t.Fatalf("a plan that does not match the digest falls back to the compiled default once: %v", fetches)
	}
	fetchErr = errors.New("offline")
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true, EvidencePlanDigest: evidenceTestPlanID})
	if !a.evidenceOn() || a.evidencePlan(time.Now()).ID != "" {
		t.Fatal("a failed fetch keeps the current plan")
	}
	fetchErr = nil
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true})
	if a.evidencePlan(time.Now()).ID != "" {
		t.Fatal("no digest means the compiled default")
	}

	a.pollCountersFor(ctx, a.snapshotDevices(), true)
	waitEvidence(t, a)
	if len(queuedEvidence(t, a)) != 1 {
		t.Fatal("evidence is queued while on")
	}
	statePath := filepath.Join(a.cfg.DataDir, evidence.StateFile)
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file: %v", err)
	}
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{})
	if a.evidenceOn() || len(queuedEvidence(t, a)) != 0 {
		t.Fatal("switching off purges the queued evidence")
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("switching off removes the evidence state: %v", err)
	}
	if len(queuedBatches(t, a)) == 0 {
		t.Fatal("the purge never touches legacy telemetry")
	}
	fetchErr = client.ErrEvidenceOff
	a.applyEvidenceSwitch(ctx, client.RemoteConfig{Evidence: true, EvidencePlanDigest: "sha256:" + strings.Repeat("ef", 32)})
	if a.evidenceOn() {
		t.Fatal("a plan endpoint that answers off switches evidence off")
	}
	a.reportEvidence(&proto.AgentHealth{})
	silent := &proto.AgentHealth{}
	a.reportEvidence(silent)
	if silent.EvidenceProtocol != 0 || silent.EvidenceOutboxFull != nil {
		t.Fatalf("no channels means no evidence protocol: %+v", silent)
	}
}

func TestDrainSendsCountersBeforeEvidence(t *testing.T) {
	var mu sync.Mutex
	var kinds []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch proto.TelemetryBatch
		_ = json.NewDecoder(r.Body).Decode(&batch)
		mu.Lock()
		kinds = append(kinds, batch.Kind)
		mu.Unlock()
		if batch.Kind == proto.KindEvidence && len(kinds) > 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	a := evidenceAgent(t, true)
	a.client = client.New(server.URL, "2.1.0", client.WithHTTPClient(server.Client()), client.WithToken("token"))
	a.pollCountersFor(context.Background(), a.snapshotDevices(), true)
	waitEvidence(t, a)
	if _, failed, _ := a.drain(context.Background()); failed {
		t.Fatal("drain failed")
	}
	if len(kinds) < 2 || kinds[len(kinds)-1] != proto.KindEvidence {
		t.Fatalf("kinds = %v", kinds)
	}
	for _, kind := range kinds[:len(kinds)-1] {
		if kind == proto.KindEvidence {
			t.Fatalf("evidence must drain after the legacy batches: %v", kinds)
		}
	}
	if len(queuedEvidence(t, a)) != 0 {
		t.Fatal("accepted evidence is acknowledged")
	}
}

func TestEvidenceOutboxFullPausesCollectionAndHealthSaysSo(t *testing.T) {
	a := evidenceAgent(t, true)
	a.evidence.full.Store(true)
	a.pollCountersFor(context.Background(), a.snapshotDevices(), true)
	waitEvidence(t, a)
	if len(queuedEvidence(t, a)) != 0 {
		t.Fatal("a full evidence outbox pauses collection")
	}
	health := &proto.AgentHealth{CollectionChannels: []string{"snmp"}}
	a.reportEvidence(health)
	if !*health.EvidenceOutboxFull {
		t.Fatalf("health = %+v", health)
	}
	if _, failed, _ := a.drainEvidence(context.Background()); failed || a.evidence.full.Load() {
		t.Fatal("an empty evidence outbox clears the flag")
	}
	items := make([]queue.Item, 0, evidenceOutboxMaxBatches)
	for i := range evidenceOutboxMaxBatches {
		items = append(items, queue.Item{BatchID: fmt.Sprintf("e%04d", i), Payload: []byte(`{}`)})
	}
	if err := a.queue.EnqueueEvidence(items, queue.Limits{}, queue.Limits{}); err != nil {
		t.Fatal(err)
	}
	batch, _ := evidence.Batch(proto.TelemetryBatch{BatchID: a.newBatchID(), CapturedAt: time.Now()},
		[]evidence.Reading{{Device: evidence.Device{Serial: "Z999ZZ00001"}, Mode: evidence.ModeRead}})
	if a.enqueueEvidence(batch) || !a.evidence.full.Load() {
		t.Fatal("the evidence cap refuses and raises the flag")
	}
}

func TestSilenceMarksTheDeviceFragileAndSurveysWaitForASlot(t *testing.T) {
	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	target := evidence.Target{SysObjectID: "1.3.6.1.4.1.367.1.1", Firmware: "1.28"}
	state := nextEvidenceState(evidence.DeviceState{}, target, evidence.Decision{Mode: evidence.ModeSurvey},
		evidence.Outcome{Silent: true, Cursor: "1.3.6.1.2.1.43.5"}, now)
	if !state.Fragile || state.FragileUntil != now.Add(evidence.FragileWait) || state.Cursor != "" || state.SurveyRunAt != now {
		t.Fatalf("state = %+v", state)
	}
	state = nextEvidenceState(state, target, evidence.Decision{Mode: evidence.ModeForced}, evidence.Outcome{}, now)
	if state.ForcedAt != now || state.ReadAt != now {
		t.Fatalf("forced = %+v", state)
	}
	a := evidenceAgent(t, true)
	for range boundary.V1.Budgets.Survey.ConcurrentDevices {
		a.evidence.surveys <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, ok := a.readEvidence(ctx, a.snapshotDevices()[0], false); ok {
		t.Fatal("a third survey waits for one of the two slots")
	}
}

func TestLargeEvidenceBatchesSplitDownToOneReading(t *testing.T) {
	batch := proto.TelemetryBatch{Kind: proto.KindEvidence, BatchID: "b1",
		Evidence: []json.RawMessage{json.RawMessage(`{"a":1}`), json.RawMessage(`{"b":2}`), json.RawMessage(`{"c":3}`)}}
	left, right, ok := splitTelemetryBatch(batch)
	if !ok || len(left.Evidence) != 1 || len(right.Evidence) != 2 || left.BatchID == right.BatchID {
		t.Fatalf("split = %+v / %+v", left, right)
	}
	if _, _, ok := splitTelemetryBatch(left); ok {
		t.Fatal("one reading is never split")
	}
	if got := string(withoutEvidenceAddress(json.RawMessage(`{"device":{"serial":"Z999ZZ00001","ip":"192.0.2.10"}}`))); strings.Contains(got, "192.0.2.10") {
		t.Fatalf("address kept: %s", got)
	}
	if got := string(withoutEvidenceAddress(json.RawMessage(`not json`))); got != "not json" {
		t.Fatalf("undecodable evidence is left for validation to refuse: %s", got)
	}
}

func TestEvidenceReadsTheManufacturerBranchOnlyFromAPrinterThatAnswersPrinterMIB(t *testing.T) {
	ricoh := "1.3.6.1.4.1.367.3.2.1."
	vendorOnly := mapSession{
		"1.3.6.1.2.1.1.1.0":        snmp.StrPDU("1.3.6.1.2.1.1.1.0", "RICOH MP 501"),
		"1.3.6.1.2.1.1.2.0":        snmp.OIDPDU("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.367.1.1"),
		ricoh + "2.1.4.0":          snmp.StrPDU(ricoh+"2.1.4.0", "SANITIZED-RICOH"),
		ricoh + "2.19.5.1.9.1":     snmp.IntPDU(ricoh+"2.19.5.1.9.1", 123456),
		ricoh + "2.24.1.1.5.1":     snmp.IntPDU(ricoh+"2.24.1.1.5.1", 2345),
		"1.3.6.1.2.1.25.3.2.1.4.1": snmp.OIDPDU("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.367.1.1"),
	}
	withPrinterMIB := mapSession{"1.3.6.1.2.1.43.10.2.1.4.1.1": snmp.IntPDU("1.3.6.1.2.1.43.10.2.1.4.1.1", 123456)}
	for oid, pdu := range vendorOnly {
		withPrinterMIB[oid] = pdu
	}
	for name, c := range map[string]struct {
		session mapSession
		proven  bool
	}{"answers Printer-MIB": {withPrinterMIB, true}, "vendor counters only": {vendorOnly, false}} {
		t.Run(name, func(t *testing.T) {
			a := evidenceAgent(t, true)
			a.devices = map[string]*device{}
			d := &device{serial: "SANITIZED-RICOH", host: "192.0.2.11", manufacturer: "Ricoh", model: "MP 501",
				sysObjectID: "1.3.6.1.4.1.367.1.1", version: snmp.V2c, community: "public", snmpAvailable: true}
			a.devices[d.serial] = d
			a.dialFn = func(*device) (snmp.Session, error) { return c.session, nil }
			pending, ok := a.readEvidence(context.Background(), d, false)
			if !ok || pending.reading.Mode != evidence.ModeSurvey {
				t.Fatalf("pending = %+v, %v", pending.reading, ok)
			}
			var read []string
			for _, b := range pending.reading.Snapshot.SNMP {
				if strings.HasPrefix(b.OID, "1.3.6.1.4.1.367.") {
					read = append(read, b.OID)
				}
			}
			if c.proven != (len(read) > 0) || pending.state.PrinterMIB != c.proven {
				t.Fatalf("manufacturer values read = %v, remembered proof = %v; want proof %v", read, pending.state.PrinterMIB, c.proven)
			}
		})
	}
}
