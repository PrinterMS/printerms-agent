package installtoken

import (
	"crypto/sha256"
	"encoding/base32"
	"net/url"
	"strings"
)

const StatusShortcutFileName = "PrinterMS Ügynök állapota.url"

// ADR-0140
func NodeStatusKey(deviceToken string) string {
	sum := sha256.Sum256([]byte("printerms-node-status:" + deviceToken))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])
}

// ADR-0140
func AgentSiteFor(serverURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || parsed.Scheme != "https" || !strings.HasPrefix(parsed.Host, "api.") || parsed.Path != "" && parsed.Path != "/" {
		return ""
	}
	return "https://agent." + strings.TrimPrefix(parsed.Host, "api.")
}

// ADR-0140
func StatusShortcut(agentSite, deviceToken string) string {
	return "[InternetShortcut]\r\nURL=" + strings.TrimRight(agentSite, "/") + "/allapot#" + NodeStatusKey(deviceToken) + "\r\n"
}
