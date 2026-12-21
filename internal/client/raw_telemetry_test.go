package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestSendTelemetryRawSendsStoredBytes(t *testing.T) {
	var mu sync.Mutex
	var got [][]byte
	var encodings []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Errorf("invalid gzip body: %v", err)
				return
			}
			if body, err = io.ReadAll(zr); err != nil {
				t.Errorf("invalid gzip body: %v", err)
				return
			}
		}
		mu.Lock()
		got = append(got, body)
		encodings = append(encodings, r.Header.Get("Content-Encoding"))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	c := New(srv.URL, "1.0.0", WithHTTPClient(srv.Client()), WithToken("dca_live_tok"))

	small := []byte(`{"batch_id":"small","kind":"status"}`)
	if err := c.SendTelemetryRaw(context.Background(), small); err != nil {
		t.Fatal(err)
	}
	c.EnableGzip()
	large := []byte(fmt.Sprintf(`{"batch_id":"large","kind":"counters","pad":%q}`, bytes.Repeat([]byte("a"), 4096)))

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.SendTelemetryRaw(context.Background(), large); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	if len(got) != 17 || !bytes.Equal(got[0], small) || encodings[0] != "" {
		t.Fatalf("plain body = %q (%q), requests = %d", got[0], encodings[0], len(got))
	}
	for i := 1; i < len(got); i++ {
		if !bytes.Equal(got[i], large) || encodings[i] != "gzip" {
			t.Fatalf("body %d did not round-trip through gzip (%q)", i, encodings[i])
		}
	}
}
