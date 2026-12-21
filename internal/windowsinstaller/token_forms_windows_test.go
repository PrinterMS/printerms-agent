//go:build windows

package windowsinstaller

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func protectTokenForTest(t *testing.T, token string) string {
	t.Helper()
	plain := []byte(token)
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		t.Fatalf("CryptProtectData: %v", err)
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) }()
	blob := unsafe.Slice(out.Data, out.Size)
	return "dpapi:v1:" + base64.StdEncoding.EncodeToString(blob)
}

type tokenFormFixture struct {
	name    string
	content func(t *testing.T, token string) string
}

func tokenFormFixtures() []tokenFormFixture {
	return []tokenFormFixture{
		{"plaintext", func(_ *testing.T, token string) string { return token }},
		{"plaintext with newline", func(_ *testing.T, token string) string { return token + "\n" }},
		{"protected", func(t *testing.T, token string) string { return protectTokenForTest(t, token) }},
		{"protected with CRLF", func(t *testing.T, token string) string { return protectTokenForTest(t, token) + "\r\n" }},
	}
}

func writeTokenFileForTest(t *testing.T, dataDir, content string) string {
	t.Helper()
	path := filepath.Join(dataDir, "device_token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadFixedDeviceTokenReadsPlaintextAndProtectedTokens(t *testing.T) {
	token := deviceTokenForTest(51)
	for _, fixture := range tokenFormFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			dataDir := t.TempDir()
			writeTokenFileForTest(t, dataDir, fixture.content(t, token))
			got, err := readFixedDeviceToken(dataDir)
			if err != nil {
				t.Fatalf("readFixedDeviceToken: %v", err)
			}
			if got != token {
				t.Fatalf("readFixedDeviceToken() = %q, want the plaintext token", got)
			}
		})
	}
}

func TestReadFixedDeviceTokenRejectsInvalidProtectedTokens(t *testing.T) {
	valid := protectTokenForTest(t, deviceTokenForTest(52))
	cases := map[string]string{
		"nothing after the prefix":     "dpapi:v1:",
		"not base64":                   "dpapi:v1:***not base64***",
		"base64 that is not a blob":    "dpapi:v1:" + base64.StdEncoding.EncodeToString([]byte("definitely not a DPAPI blob")),
		"truncated blob":               valid[:len(valid)-12],
		"unknown protection version":   "dpapi:v2:" + strings.TrimPrefix(valid, "dpapi:v1:"),
		"protects something not a key": protectTokenForTest(t, "this-is-not-a-device-token"),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			writeTokenFileForTest(t, dataDir, content)
			got, err := readFixedDeviceToken(dataDir)
			if err == nil {
				t.Fatalf("readFixedDeviceToken accepted an invalid protected token and returned %q", got)
			}
			if got != "" {
				t.Fatalf("token = %q on error, want empty so a blob is never used as a bearer token", got)
			}
		})
	}
}

func TestLoadDeviceIdentitiesRevokesTheUnprotectedToken(t *testing.T) {
	oldToken := deviceTokenForTest(54)
	currentToken := deviceTokenForTest(55)
	provenance := newIdentityProvenance(ReleaseChannelDevelopment, "http://127.0.0.1:18181")
	for _, fixture := range tokenFormFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			oldDir := t.TempDir()
			currentDir := t.TempDir()
			writeTokenFileForTest(t, oldDir, fixture.content(t, oldToken))
			writeTokenFileForTest(t, currentDir, fixture.content(t, currentToken))
			sources := []identitySource{
				newIdentitySource(oldDir, "", provenance),
				newIdentitySource(currentDir, "", provenance),
			}
			identities, err := loadDeviceIdentities(sources, currentToken)
			if err != nil {
				t.Fatalf("loadDeviceIdentities: %v", err)
			}
			if len(identities) != 1 || identities[0].token != oldToken {
				t.Fatalf("identities = %+v, want exactly the old identity with its plaintext token", identities)
			}
		})
	}
}

func TestOrphanedIdentityQuarantineAcceptsAProtectedMarker(t *testing.T) {
	for _, fixture := range tokenFormFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			dataDir := t.TempDir()
			content := fixture.content(t, deviceTokenForTest(56))
			path := writeTokenFileForTest(t, dataDir, content)

			raw, err := readUnprovenancedTokenMarkerNoFollow(path)
			if err != nil {
				t.Fatalf("readUnprovenancedTokenMarkerNoFollow refused a %s marker: %v", fixture.name, err)
			}
			if string(raw) != content {
				t.Fatalf("marker was altered while being read for quarantine: got %d bytes, want %d", len(raw), len(content))
			}

			tx := transaction{paths: Paths{DataDir: dataDir}, hadDataDir: true, quarantineOldState: true}
			if err := tx.validateQuarantineSource(); err != nil {
				t.Fatalf("validateQuarantineSource refused a %s marker: %v", fixture.name, err)
			}
			if present, err := hasDirectRegularTokenMarker(dataDir); err != nil || !present {
				t.Fatalf("hasDirectRegularTokenMarker = %v, %v for a %s marker", present, err, fixture.name)
			}
		})
	}
}

func TestLoadApprovedTokenReadsPlaintextAndProtectedActivationTokens(t *testing.T) {
	requireElevatedBoundaryTest(t)
	token := deviceTokenForTest(57)
	for _, fixture := range tokenFormFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			workspace := activationWorkspaceForRoot(filepath.Join(t.TempDir(), strings.Repeat("b", 32)))
			if err := os.MkdirAll(workspace.StateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := writeAdministratorOnlyAtomic(workspace.tokenPath(), []byte(fixture.content(t, token))); err != nil {
				t.Fatal(err)
			}
			got, approved, err := workspace.loadApprovedToken()
			if err != nil || !approved {
				t.Fatalf("loadApprovedToken: approved=%v err=%v", approved, err)
			}
			if string(got) != token {
				t.Fatalf("loadApprovedToken() = %q, want the plaintext token", got)
			}
			if !workspace.hasRecoverableState() {
				t.Fatalf("a workspace holding a %s approved token must stay recoverable", fixture.name)
			}
		})
	}
}

func TestLoadApprovedTokenRejectsAnInvalidProtectedToken(t *testing.T) {
	requireElevatedBoundaryTest(t)
	workspace := activationWorkspaceForRoot(filepath.Join(t.TempDir(), strings.Repeat("c", 32)))
	if err := os.MkdirAll(workspace.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	corrupt := "dpapi:v1:" + base64.StdEncoding.EncodeToString([]byte("definitely not a DPAPI blob"))
	if err := writeAdministratorOnlyAtomic(workspace.tokenPath(), []byte(corrupt)); err != nil {
		t.Fatal(err)
	}
	if got, approved, err := workspace.loadApprovedToken(); err == nil {
		t.Fatalf("loadApprovedToken accepted a corrupt protected token: %q approved=%v", got, approved)
	}
}
