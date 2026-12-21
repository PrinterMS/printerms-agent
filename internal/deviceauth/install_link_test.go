package deviceauth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

const testInstallToken = "K7QM4P2XABCDEFGHIJKLMNOPQR"

func approvedPoll() proto.DeviceAuthorizationTokenResponse {
	return proto.DeviceAuthorizationTokenResponse{Status: "approved", AgentID: "agent-1", Token: approvedTestToken,
		TokenPrefix: "dca_live_AAAAA", OrganizationName: "Kft", NetworkName: "Iroda", NodeName: "PC"}
}

func TestActivatePublicWithInstallTokenSkipsTheCode(t *testing.T) {
	configuration := publicTestConfig(t)
	auto := liveAuthorization()
	auto.AutoApproved = true
	apiClient := &fakeAuthorizationClient{creates: []proto.DeviceAuthorizationResponse{auto}, polls: []proto.DeviceAuthorizationTokenResponse{approvedPoll()}}
	var delays []time.Duration
	notified, refused := false, ""
	var approval Approval
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{
		Hostname: "PC", InstallToken: " k7qm4p2xabcdefghijklmnopqr ",
		Notify:              func(Notice) { notified = true },
		InstallTokenRefused: func(code string) { refused = code },
		Approved:            func(value Approval) { approval = value },
	}, func(_ context.Context, delay time.Duration) bool { delays = append(delays, delay); return true }, time.Now)
	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if len(apiClient.createCalls) != 1 || apiClient.createCalls[0].installToken != testInstallToken {
		t.Fatalf("token not sent normalized: %+v", apiClient.createCalls)
	}
	if notified || refused != "" || approval.NetworkName != "Iroda" || configuration.LoadToken() != approvedTestToken {
		t.Fatalf("notified=%v refused=%q approval=%+v", notified, refused, approval)
	}
	if len(delays) == 0 || delays[0] != 0 {
		t.Fatalf("auto-approved first poll waited: %v", delays)
	}
}

func TestActivatePublicFallsBackToCodeWhenTheLinkIsRefused(t *testing.T) {
	for _, code := range []string{client.ProblemInstallLinkInvalid, client.ProblemInstallLinkExhausted} {
		t.Run(code, func(t *testing.T) {
			configuration := publicTestConfig(t)
			refusal := &client.ProblemError{Status: 410, Code: code, Err: fmt.Errorf("%w: refused", client.ErrRejected)}
			apiClient := &fakeAuthorizationClient{
				createErrors: []error{refusal},
				creates:      []proto.DeviceAuthorizationResponse{{}, liveAuthorization()},
				polls:        []proto.DeviceAuthorizationTokenResponse{approvedPoll()},
			}
			var notices []Notice
			refusedCodes := []string{}
			err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{
				Hostname: "PC", InstallToken: testInstallToken,
				Notify:              func(notice Notice) { notices = append(notices, notice) },
				InstallTokenRefused: func(code string) { refusedCodes = append(refusedCodes, code) },
			}, immediateWait, time.Now)
			if err != nil {
				t.Fatalf("activatePublic: %v", err)
			}
			calls := apiClient.createCalls
			if len(calls) != 2 || calls[0].installToken != testInstallToken || calls[1].installToken != "" ||
				calls[0].deviceCode != calls[1].deviceCode || calls[0].userCode != calls[1].userCode {
				t.Fatalf("fallback did not retry the same codes without the token: %+v", calls)
			}
			if len(refusedCodes) != 1 || refusedCodes[0] != code || len(notices) != 1 {
				t.Fatalf("refused=%v notices=%d", refusedCodes, len(notices))
			}
		})
	}
}

func TestActivatePublicIgnoresMalformedInstallToken(t *testing.T) {
	configuration := publicTestConfig(t)
	apiClient := &fakeAuthorizationClient{creates: []proto.DeviceAuthorizationResponse{liveAuthorization()}, polls: []proto.DeviceAuthorizationTokenResponse{approvedPoll()}}
	refused := ""
	err := activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{
		Hostname: "PC", InstallToken: "not-a-token", InstallTokenRefused: func(code string) { refused = code },
	}, immediateWait, time.Now)
	if err != nil || refused != "invalid_format" || apiClient.createCalls[0].installToken != "" {
		t.Fatalf("err=%v refused=%q calls=%+v", err, refused, apiClient.createCalls)
	}
}
