package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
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

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func hybridModelDefinitionRoot(t *testing.T) (modeldefs.TrustRoot, []modeldefs.PrivateSigner) {
	t.Helper()
	publicKeys := map[string]ed25519.PublicKey{}
	mldsaKeys := map[string]*mldsa.PublicKey{}
	var signers []modeldefs.PrivateSigner
	for _, id := range []string{"modeldefs-a", "modeldefs-b"} {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[id], mldsaKeys[id] = publicKey, mlKey.PublicKey()
		signers = append(signers, modeldefs.PrivateSigner{KeyID: id, PrivateKey: privateKey, MLDSA: mlKey})
	}
	encoded, err := modeldefs.EncodeHybridTrustRoot(2, publicKeys, mldsaKeys)
	if err != nil {
		t.Fatal(err)
	}
	root, err := modeldefs.ParseTrustRoot(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return root, signers
}

func TestHybridAgentAdvertisesV2AndFetchesOnlyV2DefinitionPaths(t *testing.T) {
	now := time.Now().UTC()
	root, signers := hybridModelDefinitionRoot(t)
	dir := t.TempDir()
	active := modeldefs.NewStore(filepath.Join(dir, "model-definitions.json"), root, nil)
	shadow := modeldefs.NewShadowStore(filepath.Join(dir, "model-definitions-shadow.json"), root, nil)
	for _, store := range []*modeldefs.Store{active, shadow} {
		if err := store.Load(); err != nil {
			t.Fatal(err)
		}
	}
	activeBundle := shadowTestBundle(now, kyoceraShadowDefinition)
	activeBundle.Purpose = ""
	sign := func(bundle modeldefs.Bundle) ([]byte, string) {
		payload, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := modeldefs.Sign(payload, signers, now, root)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		return raw, fmt.Sprintf("%x", sum[:])
	}
	activeRaw, activeDigest := sign(activeBundle)
	shadowRaw, shadowDigest := sign(shadowTestBundle(now, kyoceraShadowDefinition))
	var health *proto.AgentHealth
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serve := func(raw []byte, digest string) {
			w.Header().Set("ETag", `"`+digest+`"`)
			_, _ = w.Write(raw)
		}
		switch r.URL.Path {
		case "/api/v1/dca/telemetry":
			body, _ := io.ReadAll(r.Body)
			var batch proto.TelemetryBatch
			if json.Unmarshal(body, &batch) == nil {
				health = batch.Health
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"model_definitions_digest": activeDigest, "model_definitions_shadow_digest": shadowDigest,
			})
		case "/api/v1/dca/model-definitions-v2":
			serve(activeRaw, activeDigest)
		case "/api/v1/dca/model-definitions-v2/shadow":
			serve(shadowRaw, shadowDigest)
		default:
			t.Errorf("hybrid agent requested %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	agent := newTestAgent(t)
	agent.client = client.New(server.URL, "test", client.WithHTTPClient(server.Client()), client.WithToken("device-token"))
	agent.modelDefinitions, agent.shadowDefinitions = active, shadow

	agent.sendHeartbeat(context.Background())

	if health == nil || health.ModelDefinitionEnvelopeProtocol != proto.HybridEnvelopeProtocol || health.UpdateManifestEnvelopeProtocol != 0 {
		t.Fatalf("health envelope protocols = %+v", health)
	}
	if active.Digest() != activeDigest || shadow.Digest() != shadowDigest {
		t.Fatalf("installed digests = %q, %q", active.Digest(), shadow.Digest())
	}
}

func TestEnvelopeProtocolsFollowTheCompiledRoots(t *testing.T) {
	agent := newTestAgent(t)
	if update, definitions := agent.envelopeProtocols(); update != 0 || definitions != 0 {
		t.Fatalf("no stores: envelopeProtocols() = %d, %d", update, definitions)
	}
	publicKeys := map[string]ed25519.PublicKey{}
	mldsaKeys := map[string]*mldsa.PublicKey{}
	for _, id := range []string{"update-a", "update-b"} {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[id], mldsaKeys[id] = publicKey, mlKey.PublicKey()
	}
	encoded, err := agentupdate.EncodeHybridTrustRoot(2, publicKeys, mldsaKeys, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := agentupdate.ParseTrustRoot(encoded)
	if err != nil {
		t.Fatal(err)
	}
	agent.updateManifests = agentupdate.NewStore(filepath.Join(t.TempDir(), "agent-update-manifest.json"), root, nil)

	if update, definitions := agent.envelopeProtocols(); update != proto.HybridEnvelopeProtocol || definitions != 0 {
		t.Fatalf("hybrid update root: envelopeProtocols() = %d, %d", update, definitions)
	}
}
