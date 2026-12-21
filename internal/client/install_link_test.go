package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestInstallLinkProblemCodesAndPublicEndpoints(t *testing.T) {
	const token = "K7QM4P2XABCDEFGHIJKLMNOPQR"
	var failureBody map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/dca/device-authorizations":
			var request proto.DeviceAuthorizationRequest
			_ = json.NewDecoder(r.Body).Decode(&request)
			w.Header().Set("Content-Type", "application/problem+json")
			if request.InstallToken == "GONE" {
				w.WriteHeader(http.StatusGone)
				_, _ = w.Write([]byte(`{"code":"dca_install_link_invalid","status":410}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"dca_install_link_exhausted","status":409}`))
		case "/api/v1/public/dca/install-link":
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"joinable":true,"serviceName":"Példa Kft.","clientName":"Ügyfél","networkName":"Iroda","printersFound":3,"installed":true}`))
		case "/api/v1/public/dca/install-link/setup-failure":
			_ = json.NewDecoder(r.Body).Decode(&failureBody)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	c := New(server.URL, "1.11.0")

	_, err := c.CreateDeviceAuthorization(context.Background(), DeviceAuthorizationParams{Hostname: "PC", InstallToken: "GONE"})
	if !errors.Is(err, ErrRejected) || ProblemCode(err) != ProblemInstallLinkInvalid || !IsInstallLinkRefusal(err) {
		t.Fatalf("410 err=%v code=%q", err, ProblemCode(err))
	}
	_, err = c.CreateDeviceAuthorization(context.Background(), DeviceAuthorizationParams{Hostname: "PC", InstallToken: token})
	if errors.Is(err, ErrRejected) || !IsInstallLinkRefusal(err) {
		t.Fatalf("409 err=%v", err)
	}
	if IsInstallLinkRefusal(errors.New("plain")) || ProblemCode(nil) != "" {
		t.Fatal("plain error classified as refusal")
	}

	status, err := c.InstallLinkStatus(context.Background(), token)
	if err != nil || status.ServiceName != "Példa Kft." || status.PrintersFound != 3 || !status.Installed {
		t.Fatalf("status %+v err=%v", status, err)
	}
	if _, err := c.InstallLinkStatus(context.Background(), "OTHER"); err == nil {
		t.Fatal("unknown token returned a status")
	}
	if err := c.ReportInstallSetupFailure(context.Background(), token, "PMS-I023"); err != nil || failureBody["code"] != "PMS-I023" {
		t.Fatalf("failure report %v %v", failureBody, err)
	}
}

func TestNodeStatusAvailableTreatsNotFoundAsAbsent(t *testing.T) {
	const key = "4HDNJMO66ASVWWXKR64FNBF2EI"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/public/dca/node-status" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer " + key:
			_, _ = w.Write([]byte(`{"serviceName":"Példa Kft.","printersFound":2}`))
		case "Bearer BROKEN":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","status":404}`))
		}
	}))
	defer server.Close()
	c := New(server.URL, "1.11.0")

	if ok, err := c.NodeStatusAvailable(context.Background(), key); !ok || err != nil {
		t.Fatalf("link key ok=%v err=%v", ok, err)
	}
	if ok, err := c.NodeStatusAvailable(context.Background(), "OTHER"); ok || err != nil {
		t.Fatalf("unknown key ok=%v err=%v", ok, err)
	}
	if ok, err := c.NodeStatusAvailable(context.Background(), "BROKEN"); ok || err == nil {
		t.Fatalf("server error ok=%v err=%v", ok, err)
	}
}
