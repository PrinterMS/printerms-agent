package deviceauth

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/proto"
)

func TestInstallTokenReplacesAPendingCodeButNotAnAutoApprovedRequest(t *testing.T) {
	configuration := publicTestConfig(t)
	store := FileStore{Path: filepath.Join(configuration.DataDir, "authorization.json")}
	pending, err := newPreparedAuthorizationState()
	if err != nil {
		t.Fatal(err)
	}
	pending.ExpiresAt, pending.IntervalSeconds = time.Now().Add(time.Hour), 5
	if err := store.Save(pending); err != nil {
		t.Fatal(err)
	}
	auto := liveAuthorization()
	auto.AutoApproved = true
	apiClient := &fakeAuthorizationClient{creates: []proto.DeviceAuthorizationResponse{auto}, polls: []proto.DeviceAuthorizationTokenResponse{approvedPoll()}}
	err = activatePublic(context.Background(), configuration, apiClient, publicTestLogger(), PublicOptions{
		Hostname: "PC", InstallToken: testInstallToken, Store: store,
	}, immediateWait, time.Now)
	if err != nil {
		t.Fatalf("activatePublic: %v", err)
	}
	if len(apiClient.createCalls) != 1 || apiClient.createCalls[0].installToken != testInstallToken ||
		apiClient.createCalls[0].deviceCode == pending.DeviceCode {
		t.Fatalf("pending code was not replaced by the link: %+v", apiClient.createCalls)
	}

	second := publicTestConfig(t)
	secondStore := FileStore{Path: filepath.Join(second.DataDir, "authorization.json")}
	approved := pending
	approved.AutoApproved = true
	if err := secondStore.Save(approved); err != nil {
		t.Fatal(err)
	}
	if loaded, err := secondStore.Load(); err != nil || !loaded.AutoApproved {
		t.Fatalf("auto approval not preserved in the stored state: %+v %v", loaded, err)
	}
	apiClient = &fakeAuthorizationClient{polls: []proto.DeviceAuthorizationTokenResponse{approvedPoll()}}
	if err := activatePublic(context.Background(), second, apiClient, publicTestLogger(), PublicOptions{
		Hostname: "PC", InstallToken: testInstallToken, Store: secondStore,
	}, immediateWait, time.Now); err != nil {
		t.Fatalf("resume auto-approved: %v", err)
	}
	if len(apiClient.createCalls) != 0 {
		t.Fatalf("auto-approved request was issued again: %+v", apiClient.createCalls)
	}
	if !stateFromResponse(auto).AutoApproved || !stateFromResponse(auto).response().AutoApproved {
		t.Fatal("auto approval lost in the state conversion")
	}
}
