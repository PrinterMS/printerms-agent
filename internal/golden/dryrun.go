package golden

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"runtime"
	"slices"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/agent"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const varies = "varies"

var randomBatchID = regexp.MustCompile(`^[0-9a-f]{32}$`)

var hostOnlyHealthKeys = []string{"desktop_integration_protocol", "token_dpapi_read"}

func NormalizeDryRun(raw []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var report any
	if err := decoder.Decode(&report); err != nil {
		return nil, err
	}
	batches := map[string]string{}
	var visit func(key string, value any) any
	visit = func(key string, value any) any {
		switch typed := value.(type) {
		case map[string]any:
			for _, k := range hostOnlyHealthKeys {
				delete(typed, k)
			}
			for _, k := range slices.Sorted(maps.Keys(typed)) {
				typed[k] = visit(k, typed[k])
			}
		case []any:
			for i := range typed {
				typed[i] = visit(key, typed[i])
			}
		case json.Number:
			if key == "outbox_stored_bytes" {
				return varies
			}
		case string:
			return normalizeText(key, typed, batches)
		}
		return value
	}
	return Encode(visit("", report))
}

func normalizeText(key, text string, batches map[string]string) string {
	switch {
	case key == "platform" && text == runtime.GOOS, key == "architecture" && text == runtime.GOARCH:
		return varies
	case key == "batch_id" && randomBatchID.MatchString(text):
		if _, seen := batches[text]; !seen {
			batches[text] = fmt.Sprintf("batch-%d", len(batches)+1)
		}
		return batches[text]
	}
	if at, err := time.Parse(time.RFC3339Nano, text); err == nil && !at.IsZero() {
		return varies
	}
	return text
}

func AgentDryRun(ctx context.Context, dial func() (snmp.Session, error)) ([]byte, error) {
	dir, err := os.MkdirTemp("", "golden-dry-run-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cfg := config.Bare()
	cfg.DataDir = dir
	cfg.SNMP.Communities = []string{"public"}
	cfg.IPP.Disabled = true
	report, err := agent.DryRun(ctx, cfg, agent.DryRunOptions{
		Hosts: []string{PrinterHost}, Ranges: []string{PrinterHost + "/32"}, ExplainLabels: true, LabelKey: LabelKey,
		Dial: func(snmp.Config) (snmp.Session, error) { return dial() }, Version: "golden",
	})
	if err != nil {
		return Encode(map[string]string{"error": err.Error()})
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	return NormalizeDryRun(raw)
}
