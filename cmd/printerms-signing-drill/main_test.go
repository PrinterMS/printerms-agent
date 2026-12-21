// ADR-0063
package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/signedenvelope"
)

type drillKey struct {
	id string
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

type drillFixture struct {
	dir, rootPath, payloadPath string
	keys                       map[string]drillKey
	root                       signedenvelope.Root
}

func newDrillFixture(t *testing.T) drillFixture {
	t.Helper()
	fixture := drillFixture{dir: t.TempDir(), keys: map[string]drillKey{}}
	root := signedenvelope.Root{Threshold: 2, Keys: map[string]ed25519.PublicKey{}, MLDSA: map[string]*mldsa.PublicKey{}}
	for _, id := range []string{"release-c-2026", "release-d-2026", "release-e-2026"} {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		root.Keys[id], root.MLDSA[id] = publicKey, mlKey.PublicKey()
		fixture.keys[id] = drillKey{id: id, ed: privateKey, ml: mlKey}
	}
	fixture.root = root
	document, err := json.Marshal(map[string]any{
		"schema_version":  signedenvelope.SchemaVersionHybrid,
		"threshold":       2,
		"keys":            signedenvelope.EncodeHybridKeys(root),
		"allowed_origins": []string{"https://agent.printerms.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.rootPath = filepath.Join(fixture.dir, "root.txt")
	writeTestFile(t, fixture.rootPath, []byte(base64.StdEncoding.EncodeToString(document)+"\n"))
	fixture.payloadPath = filepath.Join(fixture.dir, "drill.txt")
	writeTestFile(t, fixture.payloadPath, []byte("PrinterMS signing drill 2026-12-08: D lost, C + E\n"))
	return fixture
}

func writeTestFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (fixture drillFixture) signDetached(t *testing.T, ids ...string) []string {
	t.Helper()
	messagePath := filepath.Join(fixture.dir, "message-"+strings.Join(ids, "+")+".bin")
	args := []string{"-payload", fixture.payloadPath, "-trust-root", fixture.rootPath, "-message-out", messagePath}
	for _, id := range ids {
		args = append(args, "-mu-out", id+"="+filepath.Join(fixture.dir, id+"-"+strings.Join(ids, "+")+".mu"))
	}
	var stderr bytes.Buffer
	if err := run(args, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("write signing inputs: %v, stderr = %s", err, stderr.String())
	}
	message, err := os.ReadFile(messagePath)
	if err != nil {
		t.Fatal(err)
	}
	var flags []string
	for _, id := range ids {
		key := fixture.keys[id]
		mu, err := os.ReadFile(filepath.Join(fixture.dir, id+"-"+strings.Join(ids, "+")+".mu"))
		if err != nil {
			t.Fatal(err)
		}
		mlSignature, err := key.ml.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		edPath := filepath.Join(fixture.dir, id+".ed.b64")
		mlPath := filepath.Join(fixture.dir, id+".ml.b64")
		writeTestFile(t, edPath, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key.ed, message))+"\n"))
		writeTestFile(t, mlPath, []byte(base64.StdEncoding.EncodeToString(mlSignature)+"\n"))
		flags = append(flags, "-signature", id+"/ed25519="+edPath, "-signature", id+"/ml-dsa-65="+mlPath)
	}
	return flags
}

func (fixture drillFixture) assemble(t *testing.T, name string, signatureFlags []string) (string, error) {
	t.Helper()
	outPath := filepath.Join(fixture.dir, name)
	args := append([]string{"-payload", fixture.payloadPath, "-trust-root", fixture.rootPath, "-out", outPath}, signatureFlags...)
	return outPath, run(args, &bytes.Buffer{}, &bytes.Buffer{})
}

func TestDrillSignsAndVerifiesEachLossCase(t *testing.T) {
	fixture := newDrillFixture(t)
	for _, pair := range [][]string{{"release-c-2026", "release-e-2026"}, {"release-d-2026", "release-e-2026"}} {
		envelopePath, err := fixture.assemble(t, strings.Join(pair, "+")+".json", fixture.signDetached(t, pair...))
		if err != nil {
			t.Fatalf("assemble %v: %v", pair, err)
		}
		var stdout bytes.Buffer
		if err := run([]string{"verify", "-trust-root", fixture.rootPath, "-envelope", envelopePath}, &stdout, &bytes.Buffer{}); err != nil {
			t.Fatalf("verify %v: %v", pair, err)
		}
		want := "signatures present from " + strings.Join(pair, ", ")
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("verify output = %q, want it to contain %q", stdout.String(), want)
		}
	}
}

func TestDrillRefusesASingleKey(t *testing.T) {
	fixture := newDrillFixture(t)
	_, err := fixture.assemble(t, "e-only.json", fixture.signDetached(t, "release-e-2026"))
	if !errors.Is(err, errDrillThreshold) {
		t.Fatalf("assemble with E alone error = %v, want %v", err, errDrillThreshold)
	}
}

func TestDrillSignaturesNeverVerifyAsAProductEnvelope(t *testing.T) {
	fixture := newDrillFixture(t)
	envelopePath, err := fixture.assemble(t, "drill.json", fixture.signDetached(t, "release-c-2026", "release-e-2026"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(envelopePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, context := range []string{"PrinterMS agent update manifest v1\x00", "PrinterMS model definitions envelope v1\x00"} {
		product := drillConfig
		product.Context = context
		if _, err := product.Open(raw, fixture.root); err == nil {
			t.Fatalf("drill envelope verified under product context %q", context)
		}
	}
}

func TestDrillRefusesProductLookingPayloadsAndV1Roots(t *testing.T) {
	fixture := newDrillFixture(t)
	manifestPath := filepath.Join(fixture.dir, "manifest.json")
	writeTestFile(t, manifestPath, []byte(`{"schema_version":1,"sequence":1}`))
	err := run([]string{"-payload", manifestPath, "-trust-root", fixture.rootPath, "-message-out", filepath.Join(fixture.dir, "m.bin")}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "must start with") {
		t.Fatalf("manifest payload error = %v, want the drill prefix refusal", err)
	}
	v1Document, err := json.Marshal(map[string]any{"schema_version": 1, "threshold": 2, "keys": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseHybridRoot(base64.StdEncoding.EncodeToString(v1Document)); err == nil {
		t.Fatal("parseHybridRoot accepted a v1 trust root")
	}
}

func TestVerifyNeedsBothFlags(t *testing.T) {
	if err := run([]string{"verify", "-trust-root", "root.txt"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("verify without -envelope succeeded")
	}
}
