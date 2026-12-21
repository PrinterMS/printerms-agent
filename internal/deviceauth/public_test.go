package deviceauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const approvedTestToken = "dca_live_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func publicTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func publicTestConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{DataDir: t.TempDir()}
}

func liveAuthorization() proto.DeviceAuthorizationResponse {
	return proto.DeviceAuthorizationResponse{ExpiresAt: time.Now().Add(time.Hour), IntervalSeconds: 5}
}

func TestActivatePublicRenewsExpiredCodeAndReportsConnection(t *testing.T) {
	configuration := publicTestConfig(t)
	apiClient := &fakeAuthorizationClient{
		creates:    []proto.DeviceAuthorizationResponse{liveAuthorization(), liveAuthorization()},
		pollErrors: []error{client.ErrRejected},
		polls: []proto.DeviceAuthorizationTokenResponse{
			{},
			{Status: "pending"},
			{Status: "approved", AgentID: "agent-1", Token: approvedTestToken, TokenPrefix: "dca_live_AAAAA",
				OrganizationName: "Kft", NetworkName: "Iroda", NodeName: "PC"},
		},
	}
	var notices []Notice
	var approval Approval
	store := FileStore{Path: filepath.Join(configuration.DataDir, "authorization.json")}
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{
		Hostname: "PC", LocalSubnets: []string{"192.168.1.0/24"}, Store: store,
		RequestedCIDRs: []string{"10.20.0.9/24", "fd00::/64", "10.20.1.15", "10.20.0.0/24"},
		Notify:         func(notice Notice) { notices = append(notices, notice) },
		Approved:       func(value Approval) { approval = value },
	}, immediateWait, time.Now)
	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if len(apiClient.createCalls) != 2 || apiClient.createCalls[0].userCode == apiClient.createCalls[1].userCode {
		t.Fatalf("expired code was not replaced by a new one: %+v", apiClient.createCalls)
	}
	for _, call := range apiClient.createCalls {
		if call.installTicket != "" || call.subnets != "192.168.1.0/24" {
			t.Fatalf("public request carried ticket or lost subnets: %+v", call)
		}
		if call.requested != "10.20.0.0/24,10.20.1.15" {
			t.Fatalf("public request requested ranges = %q", call.requested)
		}
	}
	if len(notices) != 2 || notices[0].UserCode == notices[1].UserCode {
		t.Fatalf("each code must be shown: %+v", notices)
	}
	if approval != (Approval{AgentID: "agent-1", OrganizationName: "Kft", NetworkName: "Iroda", NodeName: "PC"}) {
		t.Fatalf("approval=%+v", approval)
	}
	if configuration.LoadToken() != approvedTestToken || apiClient.token != approvedTestToken {
		t.Fatal("approved token was not persisted and applied")
	}
	if _, err := store.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private authorization must be cleared after approval: %v", err)
	}
}

func TestActivatePublicStopsWhenRejected(t *testing.T) {
	configuration := publicTestConfig(t)
	store := FileStore{Path: filepath.Join(configuration.DataDir, "authorization.json")}
	apiClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{liveAuthorization()},
		polls:   []proto.DeviceAuthorizationTokenResponse{{Status: "denied"}},
	}
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{Hostname: "PC", Store: store}, immediateWait, time.Now)
	if !errors.Is(err, ErrActivationDenied) {
		t.Fatalf("err=%v want denied", err)
	}
	if len(apiClient.createCalls) != 1 || apiClient.createCalls[0].requested != "" {
		t.Fatalf("an install without ranges must request none: %+v", apiClient.createCalls)
	}
	if _, err := store.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected authorization must be forgotten: %v", err)
	}
}

func TestActivatePublicGoesDormantAfterWaitingLimit(t *testing.T) {
	configuration := publicTestConfig(t)
	clock := time.Date(2026, 9, 24, 8, 0, 0, 0, time.UTC)
	apiClient := &fakeAuthorizationClient{
		creates:    []proto.DeviceAuthorizationResponse{liveAuthorization()},
		pollErrors: []error{client.ErrRejected},
		polls:      []proto.DeviceAuthorizationTokenResponse{{}},
	}
	now := func() time.Time { return clock }
	wait := func(context.Context, time.Duration) bool {
		clock = clock.Add(2 * time.Hour)
		return true
	}
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{Hostname: "PC", MaxWait: time.Hour}, wait, now)
	if !errors.Is(err, ErrActivationDormant) {
		t.Fatalf("err=%v want dormant", err)
	}
	if len(apiClient.createCalls) != 1 {
		t.Fatalf("dormant agent kept requesting codes: %d", len(apiClient.createCalls))
	}
}

func TestActivatePublicRerollsRefusedCodesAndRetriesTransientFailures(t *testing.T) {
	configuration := publicTestConfig(t)
	apiClient := &fakeAuthorizationClient{
		createErrors: []error{client.ErrRejected, errors.New("network down"), nil},
		creates:      []proto.DeviceAuthorizationResponse{{}, {}, liveAuthorization()},
		polls:        []proto.DeviceAuthorizationTokenResponse{{Status: "approved", AgentID: "a", Token: approvedTestToken}},
	}
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{Hostname: "PC"}, immediateWait, time.Now)
	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	calls := apiClient.createCalls
	if len(calls) != 3 || calls[0].userCode == calls[1].userCode || calls[1] != calls[2] {
		t.Fatalf("refusal must re-roll, transient failure must replay: %+v", calls)
	}
}

func TestActivatePublicResumesPreservedRequestWithoutCreating(t *testing.T) {
	configuration := publicTestConfig(t)
	store := FileStore{Path: filepath.Join(configuration.DataDir, "authorization.json")}
	state, err := newPreparedAuthorizationState()
	if err != nil {
		t.Fatal(err)
	}
	state.ExpiresAt = time.Now().Add(30 * time.Minute)
	state.IntervalSeconds = 5
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	var shown string
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{Status: "approved", AgentID: "a", Token: approvedTestToken}}}
	err = activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{
		Hostname: "PC", Store: store, Notify: func(notice Notice) { shown = notice.UserCode },
	}, immediateWait, time.Now)
	if err != nil || len(apiClient.createCalls) != 0 || shown != state.UserCode {
		t.Fatalf("resume err=%v creates=%d shown=%q want %q", err, len(apiClient.createCalls), shown, state.UserCode)
	}
}

func TestActivatePublicUsesAnExistingTokenRefusesATicketAndStopsWhenCanceled(t *testing.T) {
	configuration := publicTestConfig(t)
	if err := configuration.SaveToken(approvedTestToken); err != nil {
		t.Fatal(err)
	}
	apiClient := &fakeAuthorizationClient{}
	if err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{}, immediateWait, time.Now); err != nil || apiClient.token != approvedTestToken {
		t.Fatalf("existing token err=%v token=%q", err, apiClient.token)
	}
	withTicket := publicTestConfig(t)
	withTicket.InstallationTicket = "dca_install_x"
	if err := ActivatePublic(context.Background(), withTicket, apiClient, publicTestLogger(), PublicOptions{}); err == nil {
		t.Fatal("public activation accepted an invitation ticket")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	failing := &fakeAuthorizationClient{createErrors: []error{errors.New("offline")}}
	if err := ActivatePublic(canceled, publicTestConfig(t), failing, publicTestLogger(), PublicOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled activation err=%v", err)
	}
}

func TestStatusFileAndResumeMarker(t *testing.T) {
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "activation-status.json")
	if _, err := ReadStatus(statusPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing status err=%v", err)
	}
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := WriteStatus(statusPath, Status{State: StatusWaiting, UserCode: "ABCD-EFGH", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	status, err := ReadStatus(statusPath)
	if err != nil || !status.HasCurrentCode(time.Now()) || status.UpdatedAt.IsZero() || !status.ExpiresAt.Equal(expires) {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	if status.HasCurrentCode(expires.Add(time.Second)) {
		t.Fatal("expired code reported as current")
	}
	if err := os.WriteFile(statusPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(statusPath); err == nil {
		t.Fatal("corrupt status accepted")
	}
	resumePath := filepath.Join(dir, "activation-resume")
	if TakeResumeRequest(resumePath) {
		t.Fatal("resume taken without request")
	}
	if err := RequestResume(resumePath); err != nil || !TakeResumeRequest(resumePath) || TakeResumeRequest(resumePath) {
		t.Fatalf("resume marker must be consumed exactly once: %v", err)
	}
	store := FileStore{Path: filepath.Join(dir, "authorization.json")}
	if err := store.Clear(); err != nil {
		t.Fatalf("clearing a missing store must succeed: %v", err)
	}
	if err := os.WriteFile(store.Path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("corrupt store accepted")
	}
}

func TestActivatePublicLogMasksTheCodeButNotifyKeepsIt(t *testing.T) {
	configuration := publicTestConfig(t)
	apiClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{liveAuthorization()},
		polls: []proto.DeviceAuthorizationTokenResponse{
			{Status: "approved", AgentID: "agent-1", Token: approvedTestToken, TokenPrefix: "dca_live_AAAAA"},
		},
	}
	log, logged := logCapture()
	var notices []Notice
	store := FileStore{Path: filepath.Join(configuration.DataDir, "authorization.json")}

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{
		Hostname: "PC", Store: store,
		Notify: func(notice Notice) { notices = append(notices, notice) },
	}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if len(notices) != 1 || len(notices[0].UserCode) < 4 {
		t.Fatalf("notices = %+v", notices)
	}
	code := notices[0].UserCode
	if strings.Contains(logged.String(), code) || strings.Contains(logged.String(), code[2:]) {
		t.Fatalf("service log leaks activation code %q:\n%s", code, logged.String())
	}
	if !strings.Contains(logged.String(), "activationCode="+code[:2]+"**-****") {
		t.Fatalf("service log must carry the masked code %q:\n%s", code[:2]+"**-****", logged.String())
	}
}

func TestActivatePublicFailsClosedOnUnreadableToken(t *testing.T) {
	configuration := publicTestConfig(t)
	if err := os.MkdirAll(configuration.TokenPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	apiClient := &fakeAuthorizationClient{}
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{Hostname: "PC"}, immediateWait, time.Now)
	if err == nil {
		t.Fatal("public activation succeeded with an unreadable token")
	}
	if len(apiClient.createCalls) != 0 {
		t.Fatalf("authorization create calls = %d, want 0", len(apiClient.createCalls))
	}
}
