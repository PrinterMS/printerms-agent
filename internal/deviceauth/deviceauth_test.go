package deviceauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/proto"
)

var validDeviceAuthorizationCode = "dca_device_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))

type fakeAuthorizationClient struct {
	creates      []proto.DeviceAuthorizationResponse
	createErrors []error
	createCalls  []preparedAuthorizationCall
	onCreate     func(preparedAuthorizationCall)
	createIndex  int
	polls        []proto.DeviceAuthorizationTokenResponse
	pollErrors   []error
	pollIndex    int
	token        string
}

type preparedAuthorizationCall struct {
	deviceCode    string
	userCode      string
	installTicket string
	installToken  string
	subnets       string
	requested     string
}

func (f *fakeAuthorizationClient) CreateDeviceAuthorization(_ context.Context, params client.DeviceAuthorizationParams) (proto.DeviceAuthorizationResponse, error) {
	deviceCode, userCode := params.DeviceCode, params.UserCode
	call := preparedAuthorizationCall{
		deviceCode: deviceCode, userCode: userCode, installTicket: params.InstallTicket, installToken: params.InstallToken,
		subnets: strings.Join(params.LocalSubnets, ","), requested: strings.Join(params.RequestedCIDRs, ","),
	}
	f.createCalls = append(f.createCalls, call)
	if f.onCreate != nil {
		f.onCreate(call)
	}
	index := f.createIndex
	f.createIndex++
	if index < len(f.createErrors) && f.createErrors[index] != nil {
		return proto.DeviceAuthorizationResponse{}, f.createErrors[index]
	}
	if index >= len(f.creates) {
		return proto.DeviceAuthorizationResponse{}, errors.New("unexpected create")
	}
	response := f.creates[index]
	response.DeviceCode = deviceCode
	response.UserCode = userCode
	return response, nil
}

func (f *fakeAuthorizationClient) PollDeviceAuthorization(context.Context, string) (proto.DeviceAuthorizationTokenResponse, error) {
	index := f.pollIndex
	f.pollIndex++
	if index < len(f.pollErrors) && f.pollErrors[index] != nil {
		return proto.DeviceAuthorizationTokenResponse{}, f.pollErrors[index]
	}
	if index >= len(f.polls) {
		return proto.DeviceAuthorizationTokenResponse{}, errors.New("unexpected poll")
	}
	return f.polls[index], nil
}

func (f *fakeAuthorizationClient) SetToken(token string) { f.token = token }

func immediateWait(context.Context, time.Duration) bool { return true }

func TestWaitForApprovalReturnsOnlyCompleteApprovedCredential(t *testing.T) {
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{
		{Status: "pending"},
		{Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre"},
	}}
	authorization := proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode, ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
	}

	approved, expired, err := waitForApproval(context.Background(), apiClient, authorization, immediateWait)
	if err != nil {
		t.Fatalf("waitForApproval: %v", err)
	}
	if expired {
		t.Fatal("approved authorization reported expired")
	}
	if approved.AgentID != "agent-1" || approved.Token != "dca_live_secret" {
		t.Fatalf("unexpected approval: %+v", approved)
	}
	if apiClient.pollIndex != 2 {
		t.Fatalf("poll count = %d, want 2", apiClient.pollIndex)
	}
}

func TestWaitForApprovalRejectsIncompleteApproval(t *testing.T) {
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{Status: "approved", AgentID: "agent-1"}}}
	_, expired, err := waitForApproval(context.Background(), apiClient, proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode, ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 5,
	}, immediateWait)
	if err == nil || expired {
		t.Fatalf("incomplete approval returned err=%v expired=%v", err, expired)
	}
}

func TestWaitForApprovalReportsExpiredAuthorization(t *testing.T) {
	apiClient := &fakeAuthorizationClient{pollErrors: []error{client.ErrRejected}}
	_, expired, err := waitForApproval(context.Background(), apiClient, proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode, ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 5,
	}, immediateWait)
	if err != nil || !expired {
		t.Fatalf("rejected authorization returned err=%v expired=%v", err, expired)
	}
}

func TestWaitForApprovalIgnoresSkewedLocalExpiryUntilServerDecision(t *testing.T) {
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{
		{Status: "pending"},
		{Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre"},
	}}
	authorization := proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode, ExpiresAt: time.Now().Add(-time.Hour), IntervalSeconds: 1,
	}

	approved, expired, err := waitForApproval(context.Background(), apiClient, authorization, immediateWait)
	if err != nil || expired {
		t.Fatalf("server-approved authorization was lost to local clock skew: approved=%+v expired=%v error=%v", approved, expired, err)
	}
	if approved.Token != "dca_live_secret" || apiClient.pollIndex != 2 {
		t.Fatalf("approved=%+v polls=%d", approved, apiClient.pollIndex)
	}
}

func TestWaitForApprovalRetriesTransientFailureAfterSkewedLocalExpiry(t *testing.T) {
	transientFailure := errors.New("temporary authorization outage")
	apiClient := &fakeAuthorizationClient{
		pollErrors: []error{transientFailure},
		polls: []proto.DeviceAuthorizationTokenResponse{
			{},
			{Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre"},
		},
	}
	authorization := proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode, ExpiresAt: time.Now().Add(-time.Hour), IntervalSeconds: 1,
	}

	approved, expired, err := waitForApproval(context.Background(), apiClient, authorization, immediateWait)
	if err != nil || expired {
		t.Fatalf("transient failure after local expiry lost server approval: approved=%+v expired=%v error=%v", approved, expired, err)
	}
	if approved.Token != "dca_live_secret" || apiClient.pollIndex != 2 {
		t.Fatalf("approved=%+v polls=%d, want approved token after 2 polls", approved, apiClient.pollIndex)
	}
}

func TestActivateStopsAfterTheFirstCodeExpires(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir(), InstallationTicket: "dca_install_private"}
	apiClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{{
			DeviceCode: validDeviceAuthorizationCode, UserCode: "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
		}},
		pollErrors: []error{client.ErrRejected},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activate(context.Background(), configuration, apiClient, "host", log, nil, immediateWait)

	if !errors.Is(err, ErrActivationExpired) {
		t.Fatalf("activation error = %v, want expired activation", err)
	}
	if apiClient.createIndex != 1 {
		t.Fatalf("create count = %d, want one code only", apiClient.createIndex)
	}
	if configuration.LoadToken() != "" {
		t.Fatal("expired activation persisted a device token")
	}
}

func TestRetryDelayIsBounded(t *testing.T) {
	if got := nextRetryDelay(0); got != time.Second {
		t.Fatalf("initial retry = %s", got)
	}
	if got := nextRetryDelay(20 * time.Second); got != maximumRetryDelay {
		t.Fatalf("bounded retry = %s", got)
	}
}

func TestActivateRequiresInvitationTicket(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	err := Activate(context.Background(), configuration, &fakeAuthorizationClient{}, "host", nil, nil)
	if err == nil {
		t.Fatal("activation without an invitation ticket succeeded")
	}
}

func TestActivateRejectsFreshInvitationInExistingTokenState(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir(), InstallationTicket: "dca_install_private"}
	if err := configuration.SaveToken("dca_live_existing"); err != nil {
		t.Fatalf("save existing token: %v", err)
	}
	apiClient := &fakeAuthorizationClient{}

	err := Activate(context.Background(), configuration, apiClient, "host", nil, nil)

	if err == nil {
		t.Fatal("fresh invitation silently reused an existing device token")
	}
	if apiClient.createIndex != 0 {
		t.Fatalf("authorization create count = %d, want 0", apiClient.createIndex)
	}
	if got := configuration.LoadToken(); got != "dca_live_existing" {
		t.Fatalf("existing token changed to %q", got)
	}
}

func TestActivateStopsWhenInvitationIsRejected(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir(), InstallationTicket: "dca_install_expired"}
	apiClient := &fakeAuthorizationClient{createErrors: []error{client.ErrRejected}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activate(context.Background(), configuration, apiClient, "host", log, nil, immediateWait)

	if !errors.Is(err, client.ErrRejected) {
		t.Fatalf("activation error = %v, want rejected invitation", err)
	}
	if apiClient.createIndex != 1 {
		t.Fatalf("create count = %d, want 1", apiClient.createIndex)
	}
}

func TestActivateRetriesTransientCreateAndPersistsApproval(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir(), InstallationTicket: "dca_install_private"}
	authorization := proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode, UserCode: "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
	}
	apiClient := &fakeAuthorizationClient{
		creates:      []proto.DeviceAuthorizationResponse{{}, authorization},
		createErrors: []error{errors.New("temporary outage")},
		polls: []proto.DeviceAuthorizationTokenResponse{{
			Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
		}},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var notices []Notice

	err := activate(context.Background(), configuration, apiClient, "host", log, func(notice Notice) {
		notices = append(notices, notice)
	}, immediateWait)

	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if apiClient.createIndex != 2 || len(notices) != 1 || notices[0].UserCode != apiClient.createCalls[1].userCode {
		t.Fatalf("creates=%d notices=%+v", apiClient.createIndex, notices)
	}
	if apiClient.createCalls[0] != apiClient.createCalls[1] {
		t.Fatalf("transient retry changed prepared codes: %+v", apiClient.createCalls)
	}
	if got := configuration.LoadToken(); got != "dca_live_secret" {
		t.Fatalf("persisted token = %q", got)
	}
	if apiClient.token != "dca_live_secret" {
		t.Fatalf("client token = %q", apiClient.token)
	}
}

func TestPreparedAuthorizationStateUsesFreshValidCodes(t *testing.T) {
	first, err := newPreparedAuthorizationState()
	if err != nil {
		t.Fatalf("newPreparedAuthorizationState: %v", err)
	}
	second, err := newPreparedAuthorizationState()
	if err != nil {
		t.Fatalf("newPreparedAuthorizationState second call: %v", err)
	}
	if err := validateAuthorizationState(first); err != nil {
		t.Fatalf("prepared authorization state is invalid: %v", err)
	}
	if first.isIssued() {
		t.Fatal("prepared authorization unexpectedly has a server lifetime")
	}
	if first.DeviceCode == second.DeviceCode || first.UserCode == second.UserCode {
		t.Fatal("independent prepared authorizations reused a code")
	}
}

func TestAuthorizationStateRejectsPartialServerLifetime(t *testing.T) {
	state, err := newPreparedAuthorizationState()
	if err != nil {
		t.Fatal(err)
	}
	state.ExpiresAt = time.Now().Add(time.Minute)
	if err := validateAuthorizationState(state); err == nil {
		t.Fatal("authorization with expiry but no polling interval was accepted")
	}
}

type memoryAuthorizationStore struct {
	value   AuthorizationState
	present bool
	saves   int
	clears  int
}

func (s *memoryAuthorizationStore) Load() (AuthorizationState, error) {
	if !s.present {
		return AuthorizationState{}, os.ErrNotExist
	}
	return s.value, nil
}

func (s *memoryAuthorizationStore) Save(value AuthorizationState) error {
	s.value = value
	s.present = true
	s.saves++
	return nil
}

func (s *memoryAuthorizationStore) Clear() error {
	s.present = false
	s.clears++
	return nil
}

type protectingAuthorizationStore struct {
	memoryAuthorizationStore
	events []string
}

func (s *protectingAuthorizationStore) ProtectApprovedToken() error {
	s.events = append(s.events, "protect")
	return nil
}

func (s *protectingAuthorizationStore) Clear() error {
	s.events = append(s.events, "clear")
	return s.memoryAuthorizationStore.Clear()
}

type finalACLAuthorizationStore struct {
	memoryAuthorizationStore
	approvedToken string
	writeErr      error
	events        []string
}

func (s *finalACLAuthorizationStore) SaveApprovedToken(token string) error {
	s.events = append(s.events, "write-approved")
	if s.writeErr != nil {
		return s.writeErr
	}
	s.approvedToken = token
	return nil
}

func (s *finalACLAuthorizationStore) ProtectApprovedToken() error {
	s.events = append(s.events, "protect")
	return errors.New("approved token writer must not run the separate protection step")
}

func (s *finalACLAuthorizationStore) Clear() error {
	s.events = append(s.events, "clear")
	return s.memoryAuthorizationStore.Clear()
}

func TestActivatePublicStorePollsPreservedAuthorizationWithoutReusingInvitation(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &memoryAuthorizationStore{present: true, value: AuthorizationState{
		DeviceCode: validDeviceAuthorizationCode,
		UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
	}}
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{
		Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
	}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if apiClient.createIndex != 0 {
		t.Fatalf("authorization create count = %d, want 0", apiClient.createIndex)
	}
	if apiClient.pollIndex != 1 || store.clears != 1 || store.present {
		t.Fatalf("polls=%d clears=%d present=%v", apiClient.pollIndex, store.clears, store.present)
	}
	if got := configuration.LoadToken(); got != "dca_live_secret" {
		t.Fatalf("persisted token = %q", got)
	}
}

func TestActivatePublicStorePreservesExpiredLocalStateWhenPendingPollIsCanceled(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &memoryAuthorizationStore{present: true, value: AuthorizationState{
		DeviceCode: validDeviceAuthorizationCode,
		UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(-time.Hour), IntervalSeconds: 1,
	}}
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{Status: "pending"}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	waitCalls := 0
	waitUntilCanceled := func(context.Context, time.Duration) bool {
		waitCalls++
		if waitCalls == 1 {
			return true
		}
		cancel()
		return false
	}

	err := activatePublic(ctx, configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, waitUntilCanceled, time.Now)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("activatePublic error = %v, want context cancellation", err)
	}
	if apiClient.createIndex != 0 || apiClient.pollIndex != 1 {
		t.Fatalf("creates=%d polls=%d, want preserved authorization and one pending poll", apiClient.createIndex, apiClient.pollIndex)
	}
	if !store.present || store.clears != 0 {
		t.Fatalf("authorization state present=%v clears=%d, want preserved for retry", store.present, store.clears)
	}
	if store.value.DeviceCode != validDeviceAuthorizationCode {
		t.Fatalf("preserved device code changed to %q", store.value.DeviceCode)
	}
}

func TestActivatePublicStorePersistsAuthorizationBeforePolling(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &memoryAuthorizationStore{}
	authorization := proto.DeviceAuthorizationResponse{
		DeviceCode: validDeviceAuthorizationCode,
		UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
	}
	apiClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{authorization},
		polls:   []proto.DeviceAuthorizationTokenResponse{{Status: "approved", AgentID: "agent-1", Token: "dca_live_secret"}},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if store.saves != 2 || store.clears != 1 {
		t.Fatalf("saves=%d clears=%d, want prepared + issued saves and one clear", store.saves, store.clears)
	}
}

func TestActivatePublicStoreReusesPreparedCodesAfterCreateResponseLoss(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &memoryAuthorizationStore{}
	preparedBeforeRequest := false
	firstClient := &fakeAuthorizationClient{
		createErrors: []error{errors.New("response lost")},
		onCreate: func(call preparedAuthorizationCall) {
			preparedBeforeRequest = store.present && store.saves == 1 &&
				store.value.DeviceCode == call.deviceCode && store.value.UserCode == call.userCode
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	canceledContext, cancel := context.WithCancel(context.Background())
	cancel()

	err := activatePublic(canceledContext, configuration, firstClient, log, PublicOptions{Hostname: "host", Store: store}, sleepContext, time.Now)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("first activation error = %v, want context cancellation", err)
	}
	if !store.present || store.saves != 1 || len(firstClient.createCalls) != 1 {
		t.Fatalf("prepared state after lost response: present=%v saves=%d calls=%d", store.present, store.saves, len(firstClient.createCalls))
	}
	if !preparedBeforeRequest {
		t.Fatal("prepared authorization codes were not durably stored before the create request")
	}
	prepared := store.value
	if prepared.isIssued() {
		t.Fatal("lost create response was incorrectly marked issued")
	}
	if firstClient.createCalls[0] != (preparedAuthorizationCall{deviceCode: prepared.DeviceCode, userCode: prepared.UserCode, installTicket: configuration.InstallationTicket}) {
		t.Fatalf("request codes = %+v, persisted codes = %+v", firstClient.createCalls[0], prepared)
	}

	secondClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{{ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1}},
		polls: []proto.DeviceAuthorizationTokenResponse{{
			Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
		}},
	}
	err = activatePublic(context.Background(), configuration, secondClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)
	if err != nil {
		t.Fatalf("resumed activation: %v", err)
	}
	if len(secondClient.createCalls) != 1 || secondClient.createCalls[0] != firstClient.createCalls[0] {
		t.Fatalf("resumed request changed prepared codes: first=%+v second=%+v", firstClient.createCalls, secondClient.createCalls)
	}
	if got := configuration.LoadToken(); got != "dca_live_secret" {
		t.Fatalf("persisted token = %q", got)
	}
	if store.present || store.clears != 1 {
		t.Fatalf("completed activation state present=%v clears=%d", store.present, store.clears)
	}
}

func TestActivatePublicStoreProtectsApprovedTokenBeforeClearingAuthorization(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &protectingAuthorizationStore{}
	apiClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{{
			DeviceCode: validDeviceAuthorizationCode,
			UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
		}},
		polls: []proto.DeviceAuthorizationTokenResponse{{
			Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
		}},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if len(store.events) != 2 || store.events[0] != "protect" || store.events[1] != "clear" {
		t.Fatalf("store events = %v, want [protect clear]", store.events)
	}
	if got := configuration.LoadToken(); got != "dca_live_secret" {
		t.Fatalf("persisted token = %q", got)
	}
}

func TestActivatePublicStoreUsesFinalACLWriterInsteadOfGenericTokenSave(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &finalACLAuthorizationStore{memoryAuthorizationStore: memoryAuthorizationStore{
		present: true,
		value: AuthorizationState{
			DeviceCode: validDeviceAuthorizationCode,
			UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
		},
	}}
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{
		Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
	}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if store.approvedToken != "dca_live_secret" || apiClient.token != "dca_live_secret" {
		t.Fatalf("stored token=%q client token=%q", store.approvedToken, apiClient.token)
	}
	if len(store.events) != 2 || store.events[0] != "write-approved" || store.events[1] != "clear" {
		t.Fatalf("store events = %v, want [write-approved clear]", store.events)
	}
	if _, statErr := os.Stat(configuration.TokenPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("generic token path was written or could not be checked: %v", statErr)
	}
}

func TestActivatePublicStorePreservesAuthorizationWhenFinalACLWriterFails(t *testing.T) {
	writeFailure := errors.New("secure token replacement failed")
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &finalACLAuthorizationStore{
		memoryAuthorizationStore: memoryAuthorizationStore{
			present: true,
			value: AuthorizationState{
				DeviceCode: validDeviceAuthorizationCode,
				UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
			},
		},
		writeErr: writeFailure,
	}
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{
		Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
	}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)

	if !errors.Is(err, writeFailure) {
		t.Fatalf("activatePublic error = %v, want secure writer failure", err)
	}
	if !store.present || store.clears != 0 {
		t.Fatalf("authorization state present=%v clears=%d, want preserved after write failure", store.present, store.clears)
	}
	if len(store.events) != 1 || store.events[0] != "write-approved" {
		t.Fatalf("store events = %v, want only write-approved", store.events)
	}
	if apiClient.token != "" {
		t.Fatalf("API client received unpersisted token %q", apiClient.token)
	}
	if _, statErr := os.Stat(configuration.TokenPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("generic token path was written or could not be checked: %v", statErr)
	}
}

func TestActivatePublicStoreFinishesAlreadyPersistedApprovalWithoutCreatingOrPolling(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	if err := configuration.SaveToken("dca_live_recovered"); err != nil {
		t.Fatalf("save recovered token: %v", err)
	}
	store := &protectingAuthorizationStore{memoryAuthorizationStore: memoryAuthorizationStore{
		present: true,
		value: AuthorizationState{
			DeviceCode: validDeviceAuthorizationCode,
			UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
		},
	}}
	apiClient := &fakeAuthorizationClient{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if apiClient.createIndex != 0 || apiClient.pollIndex != 0 {
		t.Fatalf("creates=%d polls=%d, want zero", apiClient.createIndex, apiClient.pollIndex)
	}
	if apiClient.token != "dca_live_recovered" {
		t.Fatalf("client token = %q", apiClient.token)
	}
	if len(store.events) != 1 || store.events[0] != "clear" || store.present {
		t.Fatalf("store events = %v present=%v, want the preserved authorization cleared", store.events, store.present)
	}
}

func TestActivatePublicStoreClearsStoredAuthorizationAfterServerExpiry(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &memoryAuthorizationStore{present: true, value: AuthorizationState{
		DeviceCode: validDeviceAuthorizationCode,
		UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(-time.Minute), IntervalSeconds: 1,
	}}
	apiClient := &fakeAuthorizationClient{pollErrors: []error{client.ErrRejected}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	started, clockCalls := time.Now(), 0
	clock := func() time.Time {
		clockCalls++
		if clockCalls <= 2 {
			return started
		}
		return started.Add(2 * time.Hour)
	}

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store, MaxWait: time.Hour}, immediateWait, clock)

	if !errors.Is(err, ErrActivationDormant) {
		t.Fatalf("activatePublic error = %v, want ErrActivationDormant after the expired code", err)
	}
	if apiClient.createIndex != 0 || apiClient.pollIndex != 1 {
		t.Fatalf("creates=%d polls=%d, want 0 and 1", apiClient.createIndex, apiClient.pollIndex)
	}
	if store.clears == 0 || store.present {
		t.Fatalf("clears=%d present=%v, want cleared", store.clears, store.present)
	}
}

func logCapture() (*slog.Logger, *bytes.Buffer) {
	var buffer bytes.Buffer
	return slog.New(slog.NewTextHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelDebug})), &buffer
}

func TestActivationLogMasksTheCodeButTheNoticeAndBannerKeepIt(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir()}
	store := &memoryAuthorizationStore{present: true, value: AuthorizationState{
		DeviceCode: validDeviceAuthorizationCode,
		UserCode:   "ABCD-EFGH", ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1,
	}}
	apiClient := &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{{
		Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
	}}}
	log, logged := logCapture()
	var notices []Notice

	err := activatePublic(context.Background(), configuration, apiClient, log, PublicOptions{Hostname: "host", Store: store, Notify: func(notice Notice) {
		notices = append(notices, notice)
	}}, immediateWait, time.Now)

	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if strings.Contains(logged.String(), "ABCD-EFGH") || strings.Contains(logged.String(), "EFGH") {
		t.Fatalf("service log leaks the activation code:\n%s", logged.String())
	}
	if !strings.Contains(logged.String(), "activationCode=AB**-****") {
		t.Fatalf("service log must carry the masked code:\n%s", logged.String())
	}
	if len(notices) != 1 || notices[0].UserCode != "ABCD-EFGH" {
		t.Fatalf("notice must keep the full code for the console banner: %+v", notices)
	}
	var banner bytes.Buffer
	if err := WriteCodeBanner(&banner, notices[0].UserCode, notices[0].ExpiresAt, "cmd"); err != nil ||
		!strings.Contains(banner.String(), "ABCD-EFGH") || strings.Contains(banner.String(), "AB**-****") {
		t.Fatalf("console banner must show the full code: %q err=%v", banner.String(), err)
	}
}

func TestActivateLogMasksTheCodeOnTheInvitationPath(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir(), InstallationTicket: "dca_install_private"}
	apiClient := &fakeAuthorizationClient{
		creates: []proto.DeviceAuthorizationResponse{{ExpiresAt: time.Now().Add(time.Minute), IntervalSeconds: 1}},
		polls: []proto.DeviceAuthorizationTokenResponse{{
			Status: "approved", AgentID: "agent-1", Token: "dca_live_secret", TokenPrefix: "dca_live_secre",
		}},
	}
	log, logged := logCapture()
	var notices []Notice

	err := activate(context.Background(), configuration, apiClient, "host", log, func(notice Notice) {
		notices = append(notices, notice)
	}, immediateWait)

	if err != nil {
		t.Fatalf("activate: %v", err)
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

func TestActivateFailsClosedOnUnreadableToken(t *testing.T) {
	configuration := &config.Config{DataDir: t.TempDir(), InstallationTicket: "dca_install_x"}
	if err := os.MkdirAll(configuration.TokenPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	apiClient := &fakeAuthorizationClient{}
	if err := Activate(context.Background(), configuration, apiClient, "host", nil, nil); err == nil {
		t.Fatal("activation succeeded with an unreadable token")
	}
	if apiClient.createIndex != 0 {
		t.Fatalf("authorization create count = %d, want 0", apiClient.createIndex)
	}
}
