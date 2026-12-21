package windowsinstaller

import (
	"os"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/client"
)

const setupProxyURLEnvironment = "DCA_PROXY_URL"

// ADR-0123
func setupClientOptions(options ...client.Option) []client.Option {
	return append(options, client.WithProxyURL(setupProxyURL()))
}

// ADR-0123
func setupProxyURL() string {
	return strings.TrimSpace(os.Getenv(setupProxyURLEnvironment))
}
