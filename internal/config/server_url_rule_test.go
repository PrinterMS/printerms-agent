package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func clearServerURLEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"DCA_SERVER_URL", "DCA_ALLOW_CUSTOM_SERVER_URL", "DCA_PROXY_URL"} {
		t.Setenv(name, "")
	}
}

func loadServerURLConfig(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return Load(path)
}

func configField(t *testing.T, cfg *Config, name string) reflect.Value {
	t.Helper()
	field := reflect.ValueOf(cfg).Elem().FieldByName(name)
	if !field.IsValid() {
		t.Fatalf("Config has no field %s", name)
	}
	return field
}

func testSPKIPin(i int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("spki-%d", i)))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func pinListJSON(n int) string {
	pins := make([]string, n)
	for i := range pins {
		pins[i] = fmt.Sprintf("%q", testSPKIPin(i))
	}
	return "[" + strings.Join(pins, ",") + "]"
}

func TestServerURLHostMustBePrinterMS(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "apex", url: "https://printerms.com"},
		{name: "api host", url: "https://api.printerms.com"},
		{name: "staging host", url: "https://api-staging.printerms.com"},
		{name: "tenant subdomain with port", url: "https://acme.printerms.com:8443"},
		{name: "upper case host", url: "https://API.PrinterMS.com"},
		{name: "other domain", url: "https://example.com", wantErr: true},
		{name: "single label host", url: "https://x", wantErr: true},
		{name: "suffix without a dot boundary", url: "https://evilprinterms.com", wantErr: true},
		{name: "printerms as a prefix label", url: "https://printerms.com.evil.example", wantErr: true},
		{name: "printerms in the path", url: "https://evil.example/printerms.com", wantErr: true},
		{name: "printerms as userinfo", url: "https://printerms.com@evil.example", wantErr: true},
		{name: "similar tld", url: "https://api.printerms.co", wantErr: true},
		{name: "private LAN https", url: "https://192.168.1.10", wantErr: true},
		{name: "public address https", url: "https://203.0.113.9", wantErr: true},
		{name: "cloud metadata address", url: "https://169.254.169.254", wantErr: true},
		{name: "other loopback-like name", url: "https://localhost.evil.example", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearServerURLEnv(t)
			_, err := loadServerURLConfig(t, fmt.Sprintf(`{"server_url":%q}`, test.url))
			if (err != nil) != test.wantErr {
				t.Fatalf("Load(%q) error = %v, wantErr %v", test.url, err, test.wantErr)
			}
			if err != nil && !strings.Contains(test.url, "@") && !strings.Contains(err.Error(), "printerms.com") {
				t.Fatalf("error %q should name the printerms.com rule", err)
			}
		})
	}
}

func TestServerURLRuleAppliesToTheEnvironmentValue(t *testing.T) {
	clearServerURLEnv(t)
	t.Setenv("DCA_SERVER_URL", "https://env.example.com")
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("env-only Load accepted a non-printerms server URL")
	}
	t.Setenv("DCA_SERVER_URL", "https://api.printerms.com")
	if _, err := loadServerURLConfig(t, `{"server_url":"https://config.example.com"}`); err != nil {
		t.Fatalf("a valid env value must replace the config file value before validation: %v", err)
	}
}

func TestServerURLLoopbackPassesForHTTPAndHTTPS(t *testing.T) {
	for _, rawURL := range []string{
		"https://127.0.0.1:1",
		"https://127.0.0.1:8443",
		"https://127.0.0.2",
		"https://localhost:8443",
		"https://[::1]:8443",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
	} {
		t.Run(rawURL, func(t *testing.T) {
			clearServerURLEnv(t)
			cfg, err := loadServerURLConfig(t, fmt.Sprintf(`{"server_url":%q}`, rawURL))
			if err != nil {
				t.Fatalf("Load(%q): %v", rawURL, err)
			}
			if cfg.ServerURL != rawURL {
				t.Fatalf("ServerURL = %q, want %q", cfg.ServerURL, rawURL)
			}
		})
	}
}

func TestServerURLOverrideFromConfigAndEnvironment(t *testing.T) {
	t.Run("config flag", func(t *testing.T) {
		clearServerURLEnv(t)
		cfg, err := loadServerURLConfig(t, `{"server_url":"https://dca.customer.example","allow_custom_server_url":true}`)
		if err != nil {
			t.Fatalf("Load with allow_custom_server_url: %v", err)
		}
		if got := configField(t, cfg, "AllowCustomServerURL"); !got.Bool() {
			t.Fatal("AllowCustomServerURL = false, want true")
		}
	})
	t.Run("config flag false still refuses", func(t *testing.T) {
		clearServerURLEnv(t)
		if _, err := loadServerURLConfig(t, `{"server_url":"https://dca.customer.example","allow_custom_server_url":false}`); err == nil {
			t.Fatal("Load accepted a custom host with the override off")
		}
	})
	t.Run("environment flag with a config file", func(t *testing.T) {
		clearServerURLEnv(t)
		t.Setenv("DCA_ALLOW_CUSTOM_SERVER_URL", "1")
		if _, err := loadServerURLConfig(t, `{"server_url":"https://dca.customer.example"}`); err != nil {
			t.Fatalf("Load with DCA_ALLOW_CUSTOM_SERVER_URL=1: %v", err)
		}
	})
	t.Run("environment flag in env-only mode", func(t *testing.T) {
		clearServerURLEnv(t)
		t.Setenv("DCA_ALLOW_CUSTOM_SERVER_URL", "1")
		t.Setenv("DCA_SERVER_URL", "https://dca.customer.example")
		t.Setenv("DCA_DATA_DIR", t.TempDir())
		cfg, err := Load(filepath.Join(t.TempDir(), "missing.json"))
		if err != nil {
			t.Fatalf("env-only Load with the override: %v", err)
		}
		if cfg.ServerURL != "https://dca.customer.example" {
			t.Fatalf("ServerURL = %q", cfg.ServerURL)
		}
	})
	t.Run("only the value 1 enables the environment override", func(t *testing.T) {
		for _, value := range []string{"0", "false", "no", ""} {
			clearServerURLEnv(t)
			t.Setenv("DCA_ALLOW_CUSTOM_SERVER_URL", value)
			if _, err := loadServerURLConfig(t, `{"server_url":"https://dca.customer.example"}`); err == nil {
				t.Fatalf("DCA_ALLOW_CUSTOM_SERVER_URL=%q enabled the override", value)
			}
		}
	})
	t.Run("the override does not weaken the transport rule", func(t *testing.T) {
		clearServerURLEnv(t)
		if _, err := loadServerURLConfig(t, `{"server_url":"http://dca.customer.example","allow_custom_server_url":true}`); err == nil {
			t.Fatal("the override allowed http to a non-loopback host")
		}
		if _, err := loadServerURLConfig(t, `{"server_url":"ftp://dca.customer.example","allow_custom_server_url":true}`); err == nil {
			t.Fatal("the override allowed a non-http scheme")
		}
	})
}

func TestProxyURLFromConfigAndEnvironment(t *testing.T) {
	clearServerURLEnv(t)
	cfg, err := loadServerURLConfig(t, `{"server_url":"https://api.printerms.com","proxy_url":"http://proxy.corp.example:3128"}`)
	if err != nil {
		t.Fatalf("Load with proxy_url: %v", err)
	}
	if got := configField(t, cfg, "ProxyURL").String(); got != "http://proxy.corp.example:3128" {
		t.Fatalf("ProxyURL = %q", got)
	}

	t.Setenv("DCA_PROXY_URL", "http://env-proxy.corp.example:8080")
	cfg, err = loadServerURLConfig(t, `{"server_url":"https://api.printerms.com","proxy_url":"http://proxy.corp.example:3128"}`)
	if err != nil {
		t.Fatalf("Load with DCA_PROXY_URL: %v", err)
	}
	if got := configField(t, cfg, "ProxyURL").String(); got != "http://env-proxy.corp.example:8080" {
		t.Fatalf("DCA_PROXY_URL did not override: ProxyURL = %q", got)
	}

	clearServerURLEnv(t)
	t.Setenv("HTTPS_PROXY", "http://ambient.example:3128")
	t.Setenv("HTTP_PROXY", "http://ambient.example:3128")
	cfg, err = loadServerURLConfig(t, `{"server_url":"https://api.printerms.com"}`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := configField(t, cfg, "ProxyURL").String(); got != "" {
		t.Fatalf("ProxyURL = %q from ambient HTTPS_PROXY, want empty", got)
	}
}

func TestStrictTLSRequiresBetweenOneAndFourPins(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "strict with one pin", body: `"strict_tls":true,"server_spki_sha256":` + pinListJSON(1)},
		{name: "strict with four pins", body: `"strict_tls":true,"server_spki_sha256":` + pinListJSON(4)},
		{name: "strict without pins", body: `"strict_tls":true`, wantErr: true},
		{name: "strict with an empty list", body: `"strict_tls":true,"server_spki_sha256":[]`, wantErr: true},
		{name: "strict with five pins", body: `"strict_tls":true,"server_spki_sha256":` + pinListJSON(5), wantErr: true},
		{name: "not strict and no pins", body: `"strict_tls":false`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearServerURLEnv(t)
			cfg, err := loadServerURLConfig(t, `{"server_url":"https://api.printerms.com",`+test.body+`}`)
			if (err != nil) != test.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, test.wantErr)
			}
			if err != nil {
				if !strings.Contains(err.Error(), "strict_tls") && !strings.Contains(err.Error(), "server_spki_sha256") {
					t.Fatalf("error %q should name strict_tls or server_spki_sha256", err)
				}
				return
			}
			if strict := configField(t, cfg, "StrictTLS").Bool(); strict != strings.Contains(test.body, `"strict_tls":true`) {
				t.Fatalf("StrictTLS = %v for %s", strict, test.body)
			}
		})
	}
}

func TestStrictTLSKeepsThePinsInOrder(t *testing.T) {
	clearServerURLEnv(t)
	cfg, err := loadServerURLConfig(t, `{"server_url":"https://api.printerms.com","strict_tls":true,"server_spki_sha256":`+pinListJSON(2)+`}`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	pins, ok := configField(t, cfg, "ServerSPKISHA256").Interface().([]string)
	if !ok {
		t.Fatalf("ServerSPKISHA256 has type %s, want []string", configField(t, cfg, "ServerSPKISHA256").Type())
	}
	if want := []string{testSPKIPin(0), testSPKIPin(1)}; !reflect.DeepEqual(pins, want) {
		t.Fatalf("ServerSPKISHA256 = %v, want %v", pins, want)
	}
}

func TestStrictTLSWithPinsStillObeysTheServerURLRule(t *testing.T) {
	clearServerURLEnv(t)
	body := `{"server_url":"https://dca.customer.example","strict_tls":true,"server_spki_sha256":` + pinListJSON(1) + `}`
	if _, err := loadServerURLConfig(t, body); err == nil {
		t.Fatal("pins must not stand in for the printerms.com host rule")
	}
}
