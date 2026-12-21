package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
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

var kyoceraShadowDefinition = modeldefs.Definition{
	ID: "kyocera-color-5000-trial", Priority: 10, Manufacturer: "Kyocera", ModelPattern: `^Color 5000$`,
	SysObjectIDPrefix: "1.3.6.1.4.1.1347", CounterStrategy: "builtin:kyocera",
	TonerStrategy: "builtin:standard", ErrorStrategy: "builtin:standard",
}

func shadowTestBundle(now time.Time, definitions ...modeldefs.Definition) modeldefs.Bundle {
	return modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion, Sequence: 1, Version: "shadow-v1", Purpose: modeldefs.PurposeShadow,
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Definitions: definitions,
	}
}

func newShadowTestStore(t *testing.T) (*modeldefs.Store, ed25519.PrivateKey) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentTestTrustRoot(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	store := modeldefs.NewShadowStore(filepath.Join(t.TempDir(), "shadow.json"), root, nil)
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	return store, privateKey
}

func TestShadowDefinitionIsEvaluatedBesideTheActiveCollector(t *testing.T) {
	store, key := newShadowTestStore(t)
	if _, err := store.Install(signAgentTestBundle(t, shadowTestBundle(time.Now().UTC(), kyoceraShadowDefinition), key)); err != nil {
		t.Fatal(err)
	}
	agent := newTestAgent(t)
	agent.shadowDefinitions = store
	agent.dialFn = func(*device) (snmp.Session, error) {
		return &kyoceraSplitSession{serial: "KYOCERA-SHADOW-1"}, nil
	}
	matching := &device{
		serial: "KYOCERA-SHADOW-1", host: "192.0.2.31", manufacturer: "Kyocera", model: "Color 5000",
		sysObjectID: "1.3.6.1.4.1.1347.99",
	}
	other := &device{
		serial: "KYOCERA-SHADOW-1", host: "192.0.2.32", manufacturer: "Kyocera", model: "Color 9000",
		sysObjectID: "1.3.6.1.4.1.1347.99",
	}

	answered := agent.pollCountersFor(context.Background(), []*device{matching}, true)
	counters := batchesOfKind(t, agent, proto.KindCounters)
	shadows := batchesOfKind(t, agent, proto.KindShadowCounters)

	if len(answered) != 1 || len(counters) != 1 || len(counters[0].Counters) != 1 {
		t.Fatalf("active result = answered:%v counters:%+v", answered, counters)
	}
	if len(shadows) != 1 || len(shadows[0].ShadowCounters) != 1 {
		t.Fatalf("shadow batches = %+v", shadows)
	}
	shadow := shadows[0].ShadowCounters[0]
	if shadow.DefinitionID != "kyocera-color-5000-trial" || shadow.BundleVersion != "shadow-v1" ||
		shadow.Device.Serial != "KYOCERA-SHADOW-1" || shadow.Total == nil || *shadow.Total != 100 ||
		shadow.Mono == nil || *shadow.Mono != 70 || shadow.Color == nil || *shadow.Color != 30 || !shadow.HasSplit {
		t.Fatalf("shadow reading = %+v", shadow)
	}
	if err := shadows[0].Validate(); err != nil {
		t.Fatalf("shadow batch fails the wire contract: %v", err)
	}

	agent.pollCountersFor(context.Background(), []*device{other}, true)
	if again := batchesOfKind(t, agent, proto.KindShadowCounters); len(again) != 1 {
		t.Fatalf("unmatched device produced shadow batches: %+v", again)
	}
}

func TestShadowCounterReadingNeedsAValue(t *testing.T) {
	if _, ok := shadowCounterReading(&kyoceraSplitSession{serial: "X"}, &device{serial: "X", manufacturer: "Acme"},
		snmp.Counters{}, modeldefs.Selection{DefinitionID: "acme-trial", BundleVersion: "v1", CounterStrategy: "builtin:standard"},
		time.Now()); ok {
		t.Fatal("a definition that read nothing produced a shadow reading")
	}
	var agent Agent
	if _, ok := agent.shadowSelectionFor(&device{}); ok {
		t.Fatal("an agent without a shadow store selected a shadow definition")
	}
}

func TestHeartbeatAdvertisesAndInstallsTheShadowBundle(t *testing.T) {
	store, key := newShadowTestStore(t)
	raw := signAgentTestBundle(t, shadowTestBundle(time.Now().UTC(), kyoceraShadowDefinition), key)
	digestBytes := sha256.Sum256(raw)
	digest := fmt.Sprintf("%x", digestBytes[:])
	var advertised int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/dca/telemetry":
			body, _ := io.ReadAll(r.Body)
			var batch proto.TelemetryBatch
			if json.Unmarshal(body, &batch) == nil && batch.Health != nil {
				advertised = batch.Health.ModelDefinitionShadowProtocol
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"model_definitions_shadow_digest": digest})
		case "/api/v1/dca/model-definitions/shadow":
			w.Header().Set("ETag", `"`+digest+`"`)
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("device-token"))
	agent.shadowDefinitions = store

	agent.sendHeartbeat(context.Background())

	if advertised != proto.ShadowProtocol {
		t.Fatalf("advertised shadow protocol = %d", advertised)
	}
	if store.Digest() != digest {
		t.Fatalf("shadow digest = %q, want %q", store.Digest(), digest)
	}
	if agent.modelDefinitions != nil {
		t.Fatal("shadow refresh created an active store")
	}
	agent.refreshShadowDefinitions(context.Background(), digest)
	agent.refreshShadowDefinitions(context.Background(), "0000")
	if store.Digest() != digest {
		t.Fatal("a failed shadow refresh replaced the installed bundle")
	}
}
