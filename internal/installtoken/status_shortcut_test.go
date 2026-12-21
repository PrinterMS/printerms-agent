package installtoken

import (
	"strings"
	"testing"
)

func TestNodeStatusKeyMatchesTheServer(t *testing.T) {
	if got := NodeStatusKey("dca_live_TESTVECTOR"); got != "4HDNJMO66ASVWWXKR64FNBF2EI" || !Valid(got) {
		t.Fatalf("NodeStatusKey=%q", got)
	}
}

func TestAgentSiteForAndShortcut(t *testing.T) {
	for server, want := range map[string]string{
		"https://api.printerms.com":         "https://agent.printerms.com",
		"https://api.printerms.com/":        "https://agent.printerms.com",
		"https://api-staging.printerms.com": "",
		"http://127.0.0.1:8080":             "",
		"https://printerms.com":             "",
		"https://api.printerms.com/v1":      "",
		"::":                                "",
	} {
		if got := AgentSiteFor(server); got != want {
			t.Errorf("AgentSiteFor(%q)=%q want %q", server, got, want)
		}
	}
	shortcut := StatusShortcut("https://agent.printerms.com/", "dca_live_TESTVECTOR")
	if shortcut != "[InternetShortcut]\r\nURL=https://agent.printerms.com/allapot#4HDNJMO66ASVWWXKR64FNBF2EI\r\n" ||
		strings.Contains(shortcut, "dca_live") {
		t.Fatalf("shortcut %q", shortcut)
	}
}
