package windowsinstaller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/client"
)

const setupInstallToken = "K7QM4P2XABCDEFGHIJKLMNOPQR"

type fakeInstallLinkAPI struct {
	statuses   []client.InstallLinkStatus
	errs       []error
	calls      int
	reported   []string
	tokens     []string
	nodeStatus bool
	nodeErr    error
	statusKeys []string
}

func (f *fakeInstallLinkAPI) NodeStatusAvailable(_ context.Context, key string) (bool, error) {
	f.statusKeys = append(f.statusKeys, key)
	return f.nodeStatus, f.nodeErr
}

func (f *fakeInstallLinkAPI) InstallLinkStatus(_ context.Context, token string) (client.InstallLinkStatus, error) {
	f.tokens = append(f.tokens, token)
	index := f.calls
	f.calls++
	if index < len(f.errs) && f.errs[index] != nil {
		return client.InstallLinkStatus{}, f.errs[index]
	}
	if index >= len(f.statuses) {
		return f.statuses[len(f.statuses)-1], nil
	}
	return f.statuses[index], nil
}

func (f *fakeInstallLinkAPI) ReportInstallSetupFailure(_ context.Context, token, code string) error {
	f.reported = append(f.reported, token+":"+code)
	return nil
}

func TestResolveInstallToken(t *testing.T) {
	token, err := ResolveInstallToken("", `C:\Users\anna\Downloads\PrinterMS-Agent-Setup-`+strings.ToLower(setupInstallToken)+` (1).exe`)
	if err != nil || token != setupInstallToken {
		t.Fatalf("from file name: %q %v", token, err)
	}
	if token, err := ResolveInstallToken("", `C:\Downloads\PrinterMS-Agent-Setup.exe`); token != "" || err != nil {
		t.Fatalf("untagged Setup: %q %v", token, err)
	}
	if token, err := ResolveInstallToken(setupInstallToken, `C:\PrinterMS-Agent-Setup-AAAAAAAAAAAAAAAAAAAAAAAAAA.exe`); token != setupInstallToken || err != nil {
		t.Fatalf("flag must win: %q %v", token, err)
	}
	if _, err := ResolveInstallToken("bad", ""); err == nil {
		t.Fatal("invalid flag accepted")
	}
}

func TestFetchInstallLinkSummarySanitizesAndFailsSilently(t *testing.T) {
	api := &fakeInstallLinkAPI{statuses: []client.InstallLinkStatus{{ServiceName: "Példa\nNyomda  Kft.", ClientName: "Ügyfél", NetworkName: "Iroda", Joinable: true}}}
	summary, ok := fetchInstallLinkSummary(context.Background(), api, setupInstallToken)
	if !ok || summary.ServiceName != "Példa Nyomda Kft." || !summary.Joinable || api.tokens[0] != setupInstallToken {
		t.Fatalf("summary %+v ok=%v", summary, ok)
	}
	if _, ok := fetchInstallLinkSummary(context.Background(), &fakeInstallLinkAPI{errs: []error{errors.New("offline")}, statuses: []client.InstallLinkStatus{{}}}, setupInstallToken); ok {
		t.Fatal("offline lookup reported a summary")
	}
	if _, ok := fetchInstallLinkSummary(context.Background(), api, ""); ok {
		t.Fatal("no token reported a summary")
	}
}

func TestReportInstallSetupFailureSendsOnlyTheCode(t *testing.T) {
	api := &fakeInstallLinkAPI{}
	reportInstallSetupFailure(context.Background(), api, setupInstallToken, errors.Join(errors.New("x"), setupError("PMS-I021", "service", errors.New("secret detail"))))
	reportInstallSetupFailure(context.Background(), api, setupInstallToken, errors.New("plain"))
	reportInstallSetupFailure(context.Background(), api, "", setupError("PMS-I021", "service", nil))
	if len(api.reported) != 1 || api.reported[0] != setupInstallToken+":PMS-I021" {
		t.Fatalf("reported %v", api.reported)
	}
}

func TestInstallLinkCompletionDetail(t *testing.T) {
	t.Setenv("PRINTERMS_LANGUAGE", "hu")
	if got := installLinkCompletionDetail("Kft / Iroda"); got != "Csatlakozva: Kft / Iroda. A nyomtatók felderítése folyamatban van, az ablak bezárható." {
		t.Fatalf("completion detail %q", got)
	}
}

func TestNodeStatusAvailableAsksTheServerWithTheDerivedKey(t *testing.T) {
	token := []byte("dca_live_TESTVECTOR")
	api := &fakeInstallLinkAPI{nodeStatus: true}
	if !nodeStatusAvailable(context.Background(), api, "https://api.printerms.com", token) {
		t.Fatal("link-enrolled identity not recognised")
	}
	if len(api.statusKeys) != 1 || api.statusKeys[0] != "4HDNJMO66ASVWWXKR64FNBF2EI" {
		t.Fatalf("asked with %v, want the derived key and never the token", api.statusKeys)
	}
	for name, check := range map[string]bool{
		"code-enrolled": nodeStatusAvailable(context.Background(), &fakeInstallLinkAPI{nodeStatus: false}, "https://api.printerms.com", token),
		"server error":  nodeStatusAvailable(context.Background(), &fakeInstallLinkAPI{nodeStatus: true, nodeErr: errors.New("offline")}, "https://api.printerms.com", token),
		"development":   nodeStatusAvailable(context.Background(), &fakeInstallLinkAPI{nodeStatus: true}, "http://127.0.0.1:8080", token),
		"no client":     nodeStatusAvailable(context.Background(), nil, "https://api.printerms.com", token),
		"no token":      nodeStatusAvailable(context.Background(), &fakeInstallLinkAPI{nodeStatus: true}, "https://api.printerms.com", nil),
	} {
		if check {
			t.Errorf("%s: shortcut would be created", name)
		}
	}
}

func TestStatusShortcutPlan(t *testing.T) {
	for _, test := range []struct {
		upgrade, present, remove, lookup bool
	}{
		{upgrade: false, present: false, remove: true, lookup: true},
		{upgrade: false, present: true, remove: true, lookup: true},
		{upgrade: true, present: false, remove: false, lookup: true},
		{upgrade: true, present: true, remove: false, lookup: false},
	} {
		remove, lookup := statusShortcutPlan(test.upgrade, test.present)
		if remove != test.remove || lookup != test.lookup {
			t.Errorf("upgrade=%v present=%v: remove=%v lookup=%v", test.upgrade, test.present, remove, lookup)
		}
	}
}
