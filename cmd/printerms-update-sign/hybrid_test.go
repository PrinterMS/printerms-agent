package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agentupdate"
)

type hybridCLIKey struct {
	id string
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

func hybridCLIFixture(t *testing.T) (dir, rootPath, manifestPath string, keys []hybridCLIKey, root agentupdate.TrustRoot) {
	t.Helper()
	dir = t.TempDir()
	publicKeys := map[string]ed25519.PublicKey{}
	mldsaKeys := map[string]*mldsa.PublicKey{}
	for _, id := range []string{"release-c-2026", "release-d-2026"} {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		publicKeys[id], mldsaKeys[id] = publicKey, mlKey.PublicKey()
		keys = append(keys, hybridCLIKey{id: id, ed: privateKey, ml: mlKey})
	}
	encoded, err := agentupdate.EncodeHybridTrustRoot(2, publicKeys, mldsaKeys, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	if root, err = agentupdate.ParseTrustRoot(encoded); err != nil {
		t.Fatal(err)
	}
	rootPath = filepath.Join(dir, "root.txt")
	writeFile(t, rootPath, []byte(encoded+"\n"))
	now := time.Now().UTC().Truncate(time.Second)
	manifest := agentupdate.Manifest{
		SchemaVersion: 1, Sequence: 3, Version: "2.0.0", MinimumSupportedVersion: "0.1.0",
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	for index, platform := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		manifest.Artifacts = append(manifest.Artifacts, agentupdate.Artifact{
			Platform: platform, URL: "https://updates.printerms.com/2.0.0/" + platform,
			SHA256: strings.Repeat(string(rune('a'+index)), 64), Size: 10_000_000,
		})
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath = filepath.Join(dir, "manifest.json")
	writeFile(t, manifestPath, payload)
	return dir, rootPath, manifestPath, keys, root
}

func writeFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePrivatePEM(t *testing.T, path string, key any) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestRunAssemblesHybridEnvelopeFromKMSMessageAndMu(t *testing.T) {
	dir, rootPath, manifestPath, keys, root := hybridCLIFixture(t)
	messagePath := filepath.Join(dir, "message.bin")
	args := []string{"-manifest", manifestPath, "-trust-root", rootPath, "-message-out", messagePath}
	for _, key := range keys {
		args = append(args, "-mu-out", key.id+"="+filepath.Join(dir, key.id+".mu"))
	}
	var stderr bytes.Buffer
	if err := run(args, &stderr); err != nil {
		t.Fatalf("run(-message-out -mu-out) error = %v (%s)", err, stderr.String())
	}
	message, err := os.ReadFile(messagePath)
	if err != nil {
		t.Fatal(err)
	}
	assemble := []string{"-manifest", manifestPath, "-trust-root", rootPath, "-out", filepath.Join(dir, "envelope.json")}
	for _, key := range keys {
		mu, err := os.ReadFile(filepath.Join(dir, key.id+".mu"))
		if err != nil || len(mu) != 64 {
			t.Fatalf("mu for %s = %d bytes, %v", key.id, len(mu), err)
		}
		mlSignature, err := key.ml.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		edPath, mlPath := filepath.Join(dir, key.id+".ed.sig"), filepath.Join(dir, key.id+".ml.sig")
		writeFile(t, edPath, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key.ed, message))+"\n"))
		writeFile(t, mlPath, []byte(base64.StdEncoding.EncodeToString(mlSignature)+"\n"))
		assemble = append(assemble, "-signature", key.id+"/ed25519="+edPath, "-signature", key.id+"/ml-dsa-65="+mlPath)
	}

	err = run(assemble, &stderr)

	if err != nil {
		t.Fatalf("run(-signature) error = %v (%s)", err, stderr.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "envelope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentupdate.Verify(raw, root, time.Now().UTC()); err != nil {
		t.Fatalf("Verify(assembled) error = %v", err)
	}
}

func TestRunSignsHybridEnvelopeWithBothOfflineKeysPerID(t *testing.T) {
	dir, rootPath, manifestPath, keys, root := hybridCLIFixture(t)
	args := []string{"-manifest", manifestPath, "-trust-root", rootPath, "-out", filepath.Join(dir, "envelope.json")}
	for _, key := range keys {
		edPath, mlPath := filepath.Join(dir, key.id+".ed.pem"), filepath.Join(dir, key.id+".ml.pem")
		writePrivatePEM(t, edPath, key.ed)
		writePrivatePEM(t, mlPath, key.ml)
		args = append(args, "-key", key.id+"="+edPath, "-key", key.id+"="+mlPath)
	}
	var stderr bytes.Buffer

	err := run(args, &stderr)

	if err != nil {
		t.Fatalf("run(-key hybrid) error = %v (%s)", err, stderr.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "envelope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentupdate.Verify(raw, root, time.Now().UTC()); err != nil {
		t.Fatalf("Verify(signed) error = %v", err)
	}
	duplicate := append(args[:len(args):len(args)], "-key", keys[0].id+"="+filepath.Join(dir, keys[0].id+".ml.pem"))
	duplicate[5] = filepath.Join(dir, "second.json")
	if err := run(duplicate, &stderr); err == nil || !strings.Contains(err.Error(), "duplicate key id") {
		t.Fatalf("run(two ML-DSA keys for one id) error = %v", err)
	}
}

func TestRunRefusesMuForUnknownKeysOrEd25519OnlyRoots(t *testing.T) {
	dir, rootPath, manifestPath, _, _ := hybridCLIFixture(t)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v1Root, err := agentupdate.EncodeTrustRoot(2, map[string]ed25519.PublicKey{"update-a": publicKey, "update-b": secondKey}, []string{"https://updates.printerms.com"})
	if err != nil {
		t.Fatal(err)
	}
	v1RootPath := filepath.Join(dir, "v1-root.txt")
	writeFile(t, v1RootPath, []byte(v1Root))
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "unknown key", args: []string{"-manifest", manifestPath, "-trust-root", rootPath, "-mu-out", "release-x-2026=" + filepath.Join(dir, "x.mu")}, want: "not an ML-DSA-65 key"},
		{name: "Ed25519-only root", args: []string{"-manifest", manifestPath, "-trust-root", v1RootPath, "-mu-out", "update-a=" + filepath.Join(dir, "a.mu")}, want: "needs a hybrid trust root"},
		{name: "duplicate mu key", args: []string{"-manifest", manifestPath, "-trust-root", rootPath, "-mu-out", "release-c-2026=" + filepath.Join(dir, "c1.mu"), "-mu-out", "release-c-2026=" + filepath.Join(dir, "c2.mu")}, want: "duplicate -mu-out"},
		{name: "mu with -out", args: []string{"-manifest", manifestPath, "-trust-root", rootPath, "-out", filepath.Join(dir, "o.json"), "-mu-out", "release-c-2026=" + filepath.Join(dir, "c.mu")}, want: "cannot be combined"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stderr bytes.Buffer

			err := run(test.args, &stderr)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("run() error = %v, want %q", err, test.want)
			}
		})
	}
}
