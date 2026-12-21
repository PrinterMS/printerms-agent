//go:build windows

package selfremove

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func protectMarkerForTest(t *testing.T, token string) string {
	t.Helper()
	plain := []byte(token)
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		t.Fatalf("CryptProtectData: %v", err)
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) }()
	return "dpapi:v1:" + base64.StdEncoding.EncodeToString(unsafe.Slice(out.Data, out.Size))
}

func markerTokenForTest() string {
	return "dca_live_" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
}

func writeMarkerForTest(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), windowsDeviceTokenName)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWindowsDeviceTokenMarkerAcceptsPlaintextAndProtectedTokens(t *testing.T) {
	token := markerTokenForTest()
	cases := map[string]string{
		"plaintext":           token,
		"plaintext, newline":  token + "\n",
		"protected":           protectMarkerForTest(t, token),
		"protected with CRLF": protectMarkerForTest(t, token) + "\r\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateWindowsDeviceTokenMarker(writeMarkerForTest(t, content)); err != nil {
				t.Fatalf("validateWindowsDeviceTokenMarker refused a valid %s marker: %v", name, err)
			}
		})
	}
}

func TestWindowsDeviceTokenMarkerRejectsInvalidMarkers(t *testing.T) {
	valid := protectMarkerForTest(t, markerTokenForTest())
	cases := map[string]string{
		"empty":                        "",
		"not a token":                  "hello",
		"nothing after the prefix":     "dpapi:v1:",
		"not base64":                   "dpapi:v1:***not base64***",
		"base64 that is not a blob":    "dpapi:v1:" + base64.StdEncoding.EncodeToString([]byte("definitely not a DPAPI blob")),
		"truncated blob":               valid[:len(valid)-12],
		"unknown protection version":   "dpapi:v2:" + strings.TrimPrefix(valid, "dpapi:v1:"),
		"protects something not a key": protectMarkerForTest(t, "this-is-not-a-device-token"),
		"oversized":                    strings.Repeat("x", 64<<10),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateWindowsDeviceTokenMarker(writeMarkerForTest(t, content)); err == nil {
				t.Fatalf("validateWindowsDeviceTokenMarker accepted an invalid marker (%s)", name)
			}
		})
	}
}
