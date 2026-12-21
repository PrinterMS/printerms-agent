//go:build windows

package winfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCreateWithSDDLRefusesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker")
	file, err := CreateWithSDDL(path, "D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := file.Write([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = file.Close()
	if _, err := CreateWithSDDL(path, "D:P(A;;FA;;;WD)"); err == nil {
		t.Fatal("second create succeeded")
	}
}

func TestReplaceAndRandomNonce(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.WriteFile(from, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(from, to); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if raw, _ := os.ReadFile(to); string(raw) != "new" {
		t.Fatalf("got %q", raw)
	}
	nonce, err := RandomNonce(16)
	if err != nil || len(nonce) != 32 {
		t.Fatalf("nonce %q %v", nonce, err)
	}
}
