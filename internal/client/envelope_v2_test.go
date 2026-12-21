package client

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchConfigSendsEnvelopeProtocolsOnlyWhenSet(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dca/config" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		queries = append(queries, r.URL.RawQuery)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	client := New(srv.URL, "1.0.0", WithToken("t"), WithHTTPClient(srv.Client()))

	_, plainErr := client.FetchConfig(context.Background())
	client.SetEnvelopeProtocols(2, 0)
	_, updateErr := client.FetchConfig(context.Background())
	client.SetEnvelopeProtocols(2, 2)
	_, bothErr := client.FetchConfig(context.Background())

	if plainErr != nil || updateErr != nil || bothErr != nil {
		t.Fatalf("FetchConfig errors = %v, %v, %v", plainErr, updateErr, bothErr)
	}
	want := []string{
		"",
		"update_manifest_envelope_protocol=2",
		"model_definition_envelope_protocol=2&update_manifest_envelope_protocol=2",
	}
	if fmt.Sprint(queries) != fmt.Sprint(want) {
		t.Fatalf("queries = %q, want %q", queries, want)
	}
}

func TestV2EnvelopeFetchesUseTheFixedV2Paths(t *testing.T) {
	body := []byte(`{"schema_version":2}`)
	sum := sha256.Sum256(body)
	digest := fmt.Sprintf("%x", sum[:])
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("ETag", `"`+digest+`"`)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	client := New(srv.URL, "1.0.0", WithToken("t"), WithHTTPClient(srv.Client()))

	for _, fetch := range []func(context.Context, string) ([]byte, error){
		client.FetchModelDefinitionsV2, client.FetchShadowModelDefinitionsV2, client.FetchUpdateManifestV2,
	} {
		if raw, err := fetch(context.Background(), digest); err != nil || string(raw) != string(body) {
			t.Fatalf("fetch = %q, %v", raw, err)
		}
	}

	want := []string{"/api/v1/dca/model-definitions-v2", "/api/v1/dca/model-definitions-v2/shadow", "/api/v1/dca/update-manifest-v2"}
	if fmt.Sprint(paths) != fmt.Sprint(want) {
		t.Fatalf("paths = %q, want %q", paths, want)
	}
}
