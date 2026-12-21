//go:build setupdev

package windowsinstaller

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDevUIProxyForwardsToTheDevServerWithItsHost(t *testing.T) {
	devServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, request.Host+" "+request.URL.RequestURI())
	}))
	defer devServer.Close()

	proxy, err := newDevUIProxy(devServer.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://wails.localhost/src/main.tsx?t=1", nil))

	want := strings.TrimPrefix(devServer.URL, "http://") + " /src/main.tsx?t=1"
	if recorder.Code != http.StatusOK || recorder.Body.String() != want {
		t.Fatalf("proxy answered %d %q, want 200 %q", recorder.Code, recorder.Body.String(), want)
	}
}

func TestDevUIProxyRejectsAnythingButAPlainHTTPOrigin(t *testing.T) {
	for _, rawURL := range []string{
		"",
		"192.168.64.1:5173",
		"https://192.168.64.1:5173",
		"file:///C:/dist",
		"http://user@192.168.64.1:5173",
		"http://192.168.64.1:5173/app",
		"http://192.168.64.1:5173/?x=1",
	} {
		if _, err := newDevUIProxy(rawURL); err == nil {
			t.Errorf("newDevUIProxy(%q) accepted an address it must reject", rawURL)
		}
	}
}
