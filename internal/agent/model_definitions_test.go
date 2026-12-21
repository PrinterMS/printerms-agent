package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

type scalarDefinitionSession struct{}

func (session *scalarDefinitionSession) Get(oids []string) ([]snmp.PDU, error) {
	var pdus []snmp.PDU
	for _, oid := range oids {
		switch oid {
		case "1.3.6.1.4.1.55555.1.0":
			pdus = append(pdus, snmp.StrPDU(oid, "ACME-SERIAL-1"))
		case "1.3.6.1.4.1.55555.2.0":
			pdus = append(pdus, snmp.IntPDU(oid, 765432))
		case "1.3.6.1.4.1.55555.4.0":
			pdus = append(pdus, snmp.StrPDU(oid, "SC542 Fuser failure"))
		case snmp.OIDHrPrinterStatus:
			pdus = append(pdus, snmp.IntPDU(oid, 3))
		}
	}
	return pdus, nil
}

func (session *scalarDefinitionSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (session *scalarDefinitionSession) Close() error                    { return nil }

type certifiedMonoRicohSession struct {
	serial string
}

func (session *certifiedMonoRicohSession) Get(oids []string) ([]snmp.PDU, error) {
	for _, oid := range oids {
		if oid == snmp.OIDPrtGeneralSerialNumber {
			return []snmp.PDU{snmp.StrPDU(oid, session.serial)}, nil
		}
	}
	return nil, nil
}

func (session *certifiedMonoRicohSession) Walk(oid string) ([]snmp.PDU, error) {
	switch oid {
	case "1.3.6.1.4.1.367.3.2.1.2.24.1.1.5":
		return []snmp.PDU{snmp.IntPDU(oid+".1", 68)}, nil
	case "1.3.6.1.4.1.367.3.2.1.2.24.1.1.2":
		return []snmp.PDU{snmp.StrPDU(oid+".1", "Black Toner")}, nil
	default:
		return nil, nil
	}
}

func (session *certifiedMonoRicohSession) Close() error { return nil }

type kyoceraSplitSession struct {
	serial   string
	monoOnly bool
}

func (session *kyoceraSplitSession) Get(oids []string) ([]snmp.PDU, error) {
	values := map[string]snmp.PDU{
		snmp.OIDPrtGeneralSerialNumber:      snmp.StrPDU(snmp.OIDPrtGeneralSerialNumber, session.serial),
		snmp.OIDPrtMarkerLifeCount:          snmp.IntPDU(snmp.OIDPrtMarkerLifeCount, 100),
		snmp.OIDPrtMarkerCounterUnit:        snmp.IntPDU(snmp.OIDPrtMarkerCounterUnit, 7),
		"1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1", 70),
		"1.3.6.1.4.1.1347.42.3.1.2.1.1.2.1": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.2.1", 0),
		"1.3.6.1.4.1.1347.42.3.1.2.1.1.1.3": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.3", 30),
		"1.3.6.1.4.1.1347.42.3.1.2.1.1.2.3": snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.2.3", 0),
	}
	if session.monoOnly {
		values["1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1"] = snmp.IntPDU("1.3.6.1.4.1.1347.42.3.1.2.1.1.1.1", 100)
		delete(values, "1.3.6.1.4.1.1347.42.3.1.2.1.1.1.3")
		delete(values, "1.3.6.1.4.1.1347.42.3.1.2.1.1.2.3")
	}
	return mapSession(values).Get(oids)
}

func (session *kyoceraSplitSession) Walk(string) ([]snmp.PDU, error) { return nil, nil }
func (session *kyoceraSplitSession) Close() error                    { return nil }

func TestSignedMonochromeCertificationReleasesPrivateBlackOnlySnapshot(t *testing.T) {
	now := time.Now().UTC()
	store := installedAgentTestStore(t, now, "mono-v1", []modeldefs.Definition{{
		ID: "ricoh-mono-5000", Priority: 10, Manufacturer: "Ricoh", ModelPattern: `^Mono 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.367", CounterStrategy: "builtin:standard", TotalIsMono: true,
		TonerStrategy: "builtin:ricoh", ErrorStrategy: "builtin:standard",
	}})

	agent := newTestAgent(t)
	agent.modelDefinitions = store
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &certifiedMonoRicohSession{serial: "RICOH-MONO-1"}, nil
	}
	printer := &device{
		serial: "RICOH-MONO-1", host: "192.0.2.20", manufacturer: "Ricoh", model: "Mono 5000",
		sysObjectID: "1.3.6.1.4.1.367.99",
	}

	answered := agent.pollSuppliesFor(context.Background(), []*device{printer}, true)
	batches := batchesOfKind(t, agent, proto.KindSupplies)

	if len(answered) != 1 || len(batches) != 1 || len(batches[0].Supplies) != 1 ||
		batches[0].Supplies[0].LevelPct == nil || *batches[0].Supplies[0].LevelPct != 68 {
		t.Fatalf("certified private black-only snapshot = answered:%v batches:%+v", answered, batches)
	}
}

func TestExplicitCounterSplitOverridesSignedTotalOnlyMonoFallback(t *testing.T) {
	now := time.Now().UTC()
	store := installedAgentTestStore(t, now, "split-v1", []modeldefs.Definition{{
		ID: "kyocera-split-5000", Priority: 10, Manufacturer: "Kyocera", ModelPattern: `^Color 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.1347", CounterStrategy: "builtin:kyocera", TotalIsMono: true,
		TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
	}})
	agent := newTestAgent(t)
	agent.modelDefinitions = store
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &kyoceraSplitSession{serial: "KYOCERA-SPLIT-1"}, nil
	}
	printer := &device{
		serial: "KYOCERA-SPLIT-1", host: "192.0.2.21", manufacturer: "Kyocera", model: "Color 5000",
		sysObjectID: "1.3.6.1.4.1.1347.99",
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	batches := batchesOfKind(t, agent, proto.KindCounters)

	if len(answered) != 1 || len(batches) != 1 || len(batches[0].Counters) != 1 {
		t.Fatalf("explicit split result = answered:%v batches:%+v", answered, batches)
	}
	reading := batches[0].Counters[0]
	if !reading.HasSplit || reading.TotalIsMono || reading.Mono == nil || *reading.Mono != 70 ||
		reading.Color == nil || *reading.Color != 30 {
		t.Fatalf("explicit split did not override mono fallback: %+v", reading)
	}
}

func TestSignedMonochromeCounterUsesGrandTotalInsteadOfBWMeter(t *testing.T) {
	now := time.Now().UTC()
	store := installedAgentTestStore(t, now, "mono-counter-v1", []modeldefs.Definition{{
		ID: "kyocera-mono-5000", Priority: 10, Manufacturer: "Kyocera", ModelPattern: `^Mono 5000$`,
		SysObjectIDPrefix: "1.3.6.1.4.1.1347", CounterStrategy: "builtin:kyocera", TotalIsMono: true,
		TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
	}})
	agent := newTestAgent(t)
	agent.modelDefinitions = store
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &kyoceraSplitSession{serial: "KYOCERA-MONO-1", monoOnly: true}, nil
	}
	printer := &device{
		serial: "KYOCERA-MONO-1", host: "192.0.2.22", manufacturer: "Kyocera", model: "Mono 5000",
		sysObjectID: "1.3.6.1.4.1.1347.99",
	}

	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	batches := batchesOfKind(t, agent, proto.KindCounters)
	if len(answered) != 1 || len(batches) != 1 || len(batches[0].Counters) != 1 {
		t.Fatalf("monochrome total result = answered:%v batches:%+v", answered, batches)
	}
	reading := batches[0].Counters[0]
	if reading.Total == nil || *reading.Total != 100 || reading.Mono != nil || reading.Color != nil ||
		reading.HasSplit || !reading.TotalIsMono {
		t.Fatalf("monochrome model did not preserve grand total as its billing meter: %+v", reading)
	}
}

func TestHeartbeatActivatesThresholdVerifiedModelDefinition(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	root, err := agentTestTrustRoot(privateKey)
	if err != nil {
		t.Fatalf("NewTrustRoot() error = %v", err)
	}
	now := time.Now().UTC()
	bundle := modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion,
		Sequence:      1,
		Version:       "lab-v1",
		IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:     now.Add(24 * time.Hour).Format(time.RFC3339),
		Definitions: []modeldefs.Definition{{
			ID: "oem-ricoh-engine", Priority: 10, Manufacturer: "*", ModelPattern: `^ACME Office 5000$`,
			SysObjectIDPrefix: "1.3.6.1.4.1.55555", CounterStrategy: modeldefs.CounterStrategyScalarV1,
			TotalIsMono:   true,
			TonerStrategy: modeldefs.TonerStrategyScalarV1, ErrorStrategy: modeldefs.ErrorStrategyScalarV1,
			SerialOIDs: []string{"1.3.6.1.4.1.55555.1.0"},
			ScalarCounter: &modeldefs.ScalarCounterDefinition{
				Metrics: []modeldefs.ScalarCounterMetric{{
					Metric: "total", Aggregation: modeldefs.ScalarAggregationFirst,
					ValueType: modeldefs.ScalarValueInteger, OIDs: []string{"1.3.6.1.4.1.55555.2.0"},
				}},
			},
			ScalarToners: []modeldefs.ScalarTonerDefinition{{
				OID: "1.3.6.1.4.1.55555.3.0", Name: "Black Toner", Color: "black", ValueType: modeldefs.ScalarValueInteger,
			}},
			ScalarErrors: []modeldefs.ScalarErrorDefinition{{
				Key: "engine-status", OID: "1.3.6.1.4.1.55555.4.0",
				ValueType: modeldefs.ScalarValueString, ClearValues: []string{"ready", "0", ""},
			}},
		}},
	}
	raw := signAgentTestBundle(t, bundle, privateKey)
	digestBytes := sha256.Sum256(raw)
	digest := fmt.Sprintf("%x", digestBytes[:])
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Path {
		case "/api/v1/dca/telemetry":
			_ = json.NewEncoder(w).Encode(map[string]string{"model_definitions_digest": digest})
		case "/api/v1/dca/model-definitions":
			w.Header().Set("ETag", `"`+digest+`"`)
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	store := modeldefs.NewStore(filepath.Join(t.TempDir(), "definitions.json"), root, nil)
	if err := store.Load(); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("device-token"))
	agent.modelDefinitions = store

	agent.sendHeartbeat(context.Background())
	plan := agent.collectorPlanFor(&device{
		manufacturer: "", model: "ACME Office 5000", sysObjectID: "1.3.6.1.4.1.55555.9",
	})

	if requests != 2 {
		t.Fatalf("heartbeat/update requests = %d, want 2", requests)
	}
	if plan.counterStrategy != modeldefs.CounterStrategyScalarV1 || !plan.totalIsMono || plan.tonerStrategy != modeldefs.TonerStrategyScalarV1 ||
		plan.errorStrategy != modeldefs.ErrorStrategyScalarV1 {
		t.Fatalf("collector plan = %+v", plan)
	}
	if len(plan.serialOIDs) != 1 || plan.scalarCounter == nil || len(plan.scalarToners) != 1 || len(plan.scalarErrors) != 1 {
		t.Fatalf("collector scalar definitions = %+v", plan)
	}
	if plan.definitionVersion != "remote:lab-v1:oem-ricoh-engine" {
		t.Fatalf("definition version = %q", plan.definitionVersion)
	}
	agent.dialFn = func(*device) (snmp.Session, error) { return &scalarDefinitionSession{}, nil }
	printer := &device{
		serial: "ACME-SERIAL-1", host: "192.0.2.10", model: "ACME Office 5000",
		sysObjectID: "1.3.6.1.4.1.55555.9",
	}
	answered := agent.pollCountersFor(context.Background(), []*device{printer}, true)
	if len(answered) != 1 {
		t.Fatalf("custom counter answered = %v", answered)
	}
	var counter *proto.CounterReading
	for _, batch := range queuedBatches(t, agent) {
		if batch.Kind == proto.KindCounters && len(batch.Counters) == 1 {
			counter = &batch.Counters[0]
		}
	}
	if counter == nil || counter.Total == nil || *counter.Total != 765432 || !counter.TotalIsMono {
		t.Fatalf("custom counter reading = %+v", counter)
	}

	agent.pollStatusFor(context.Background(), []*device{printer}, true)
	statusBatches := batchesOfKind(t, agent, proto.KindStatus)
	if len(statusBatches) != 1 || len(statusBatches[0].Statuses) != 1 {
		t.Fatalf("custom status batches = %+v", statusBatches)
	}
	status := statusBatches[0].Statuses[0]
	if len(status.AlertSourcesCollected) != 2 || len(status.Alerts) != 1 ||
		status.Alerts[0].Source != proto.AlertSourceVendorScalar || status.Alerts[0].Index != "engine-status" {
		t.Fatalf("custom fault source snapshot = %+v", status)
	}
}

func installedAgentTestStore(
	t *testing.T,
	now time.Time,
	version string,
	definitions []modeldefs.Definition,
) *modeldefs.Store {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	root, err := agentTestTrustRoot(privateKey)
	if err != nil {
		t.Fatalf("NewTrustRoot() error = %v", err)
	}
	bundle := modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion, Sequence: 1, Version: version,
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Definitions: definitions,
	}
	store := modeldefs.NewStore(filepath.Join(t.TempDir(), "definitions.json"), root, func() time.Time { return now })
	if err := store.Load(); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if installed, installErr := store.Install(signAgentTestBundle(t, bundle, privateKey)); installErr != nil || !installed {
		t.Fatalf("Install() = %t, %v", installed, installErr)
	}
	return store
}

func signAgentTestBundle(t *testing.T, bundle modeldefs.Bundle, privateKey ed25519.PrivateKey) []byte {
	t.Helper()
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("Marshal(bundle) error = %v", err)
	}
	message := modeldefs.SignatureMessage(payload)
	signature := ed25519.Sign(privateKey, message)
	secondSignature := ed25519.Sign(secondAgentTestKey(privateKey), message)
	envelope := modeldefs.Envelope{
		SchemaVersion: modeldefs.EnvelopeSchemaVersion,
		PayloadBase64: base64.StdEncoding.EncodeToString(payload),
		Signatures: []modeldefs.Signature{
			{KeyID: "test-key", SignatureBase64: base64.StdEncoding.EncodeToString(signature)},
			{KeyID: "test-key-2", SignatureBase64: base64.StdEncoding.EncodeToString(secondSignature)},
		},
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("Marshal(envelope) error = %v", err)
	}
	return raw
}

func secondAgentTestKey(privateKey ed25519.PrivateKey) ed25519.PrivateKey {
	seed := sha256.Sum256(privateKey.Seed())
	return ed25519.NewKeyFromSeed(seed[:])
}

func agentTestTrustRoot(privateKey ed25519.PrivateKey) (modeldefs.TrustRoot, error) {
	encoded, err := modeldefs.EncodeTrustRoot(modeldefs.MinTrustRootThreshold, map[string]ed25519.PublicKey{
		"test-key":   privateKey.Public().(ed25519.PublicKey),
		"test-key-2": secondAgentTestKey(privateKey).Public().(ed25519.PublicKey),
	})
	if err != nil {
		return modeldefs.TrustRoot{}, err
	}
	return modeldefs.ParseTrustRoot(encoded)
}
