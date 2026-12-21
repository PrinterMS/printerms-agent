package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/client"
	"github.com/PrinterMS/printerms-agent/internal/config"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/evidence"
	"github.com/PrinterMS/printerms-agent/internal/ledger"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/queue"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const dryRunNotice = "Local dry run: nothing was sent to PrinterMS. Each request below is the exact body the agent would send."

const temporaryKeyNote = "No readable evidence-label.key in the data directory, so this dry run used a temporary key held in memory: its fingerprints differ from those of a real run."

const telemetryPath = "/api/v1/dca/telemetry"

type DryRunOptions struct {
	Hosts         []string
	Ranges        []string
	ExplainLabels bool
	LabelKey      []byte
	Dial          discovery.Dialer
	Version       string
}

type DryRunRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body"`
}

type LabelExplanation struct {
	Field         string          `json:"field"`
	Original      string          `json:"original"`
	Sent          string          `json:"sent"`
	EvidenceLabel *boundary.Label `json:"evidence_label,omitempty"`
	Withheld      bool            `json:"withheld,omitempty"`
}

type DryRunReport struct {
	Notice          string             `json:"notice"`
	LabelKeyNote    string             `json:"label_key_note,omitempty"`
	BoundaryVersion int                `json:"boundary_version"`
	Printers        int                `json:"printers"`
	Requests        []DryRunRequest    `json:"requests"`
	Labels          []LabelExplanation `json:"labels,omitempty"`
}

// ADR-0647 ADR-0648 ADR-0736
func DryRun(ctx context.Context, cfg *config.Config, opts DryRunOptions) (DryRunReport, error) {
	report := DryRunReport{Notice: dryRunNotice, BoundaryVersion: boundary.Version}
	if len(opts.LabelKey) != boundary.LabelKeyBytes {
		opts.LabelKey = make([]byte, boundary.LabelKeyBytes)
		if _, err := rand.Read(opts.LabelKey); err != nil {
			return DryRunReport{}, err
		}
		report.LabelKeyNote = temporaryKeyNote
	}
	explained := newEvidenceLabels()
	labeler := boundary.NewLabeler(opts.LabelKey, cfg.ClearLabels())
	if opts.ExplainLabels {
		labeler = labeler.Observed(explained.observe)
	}
	scratch, err := os.MkdirTemp("", "printerms-dry-run-")
	if err != nil {
		return DryRunReport{}, err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	local := *cfg
	local.DataDir = scratch
	if len(opts.Ranges) > 0 {
		local.CIDRs = opts.Ranges
	}
	q, err := queue.Open(filepath.Join(scratch, "outbox.db"))
	if err != nil {
		return DryRunReport{}, err
	}
	defer func() { _ = q.Close() }()
	offline := client.New("https://dry-run.invalid", opts.Version, client.WithHTTPClient(&http.Client{Transport: refuseTransport{}}))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(&local, offline, q, opts.Version, quiet,
		WithLedger(ledger.Open(ledger.Options{Dir: filepath.Join(scratch, "ledger"), Enabled: cfg.LedgerEnabled()})))
	a.role = roleActive
	if a.evidence.ready {
		a.evidence.collector = evidence.NewCollector(labeler)
	}
	if opts.Dial != nil {
		a.prober = discovery.NewProber(opts.Dial, local.SNMP.Communities, local.SNMP.V3, local.SNMPTimeout(), local.SNMP.Retries)
		a.prober.SetMinVersion(local.SNMPMinVersion())
		a.dialFn = func(d *device) (snmp.Session, error) { return opts.Dial(a.snmpConfig(d)) }
	}
	var originals, sent []proto.TelemetryBatch
	a.outboundObserver = func(original, masked proto.TelemetryBatch) {
		originals, sent = append(originals, original), append(sent, masked)
	}
	var found []discovery.Identity
	for _, host := range opts.Hosts {
		if ctx.Err() != nil {
			break
		}
		if id, probeErr := a.prober.Probe(ctx, host); probeErr == nil && id != nil && id.SNMPAvailable {
			found = append(found, *id)
		}
	}
	toPrime, _, _ := a.mergeDiscovered(found, map[string]bool{}, map[string]bool{})
	a.primeDevices(ctx, toPrime)
	a.evidence.mu.Lock()
	a.evidence.on = true
	a.evidence.mu.Unlock()
	a.collectEvidence(ctx, a.snapshotDevices(), false)

	report.Printers = len(toPrime)
	heartbeat, err := json.Marshal(proto.TelemetryBatch{Kind: proto.KindHeartbeat, BatchID: "heartbeat", AgentVersion: opts.Version,
		Platform: runtime.GOOS, Architecture: runtime.GOARCH, Health: a.heartbeatHealth()})
	if err != nil {
		return DryRunReport{}, err
	}
	report.Requests = append(report.Requests, DryRunRequest{Method: http.MethodPost, Path: telemetryPath, Body: heartbeat})
	items, err := q.PendingBytes(math.MaxInt32, math.MaxInt64)
	if err != nil {
		return DryRunReport{}, err
	}
	evidenceItems, err := q.PendingEvidence(math.MaxInt32, math.MaxInt64)
	if err != nil {
		return DryRunReport{}, err
	}
	for _, item := range append(items, evidenceItems...) {
		report.Requests = append(report.Requests, DryRunRequest{Method: http.MethodPost, Path: telemetryPath, Body: item.Payload})
	}
	if opts.ExplainLabels {
		report.Labels = append(explainLabels(originals, sent, boundary.NewLabeler(opts.LabelKey, cfg.ClearLabels())), explained.list()...)
	}
	return report, nil
}

type evidenceLabels struct {
	mu   sync.Mutex
	seen map[string]LabelExplanation
}

func newEvidenceLabels() *evidenceLabels { return &evidenceLabels{seen: map[string]LabelExplanation{}} }

// ADR-0736
func (e *evidenceLabels) observe(original string, label boundary.Label, ok bool) {
	explanation := LabelExplanation{Field: "evidence_label", Original: original, Withheld: !ok}
	switch {
	case ok && label.Clear != nil:
		explanation.Sent, explanation.EvidenceLabel = *label.Clear, &label
	case ok:
		explanation.Sent, explanation.EvidenceLabel = label.Hash, &label
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen[original] = explanation
}

func (e *evidenceLabels) list() []LabelExplanation {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]LabelExplanation, 0, len(e.seen))
	for _, explanation := range e.seen {
		out = append(out, explanation)
	}
	slices.SortFunc(out, func(a, b LabelExplanation) int { return strings.Compare(a.Original, b.Original) })
	return out
}

type refuseTransport struct{}

func (refuseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dry run: nothing is sent")
}

// ADR-0646
func explainLabels(originals, sent []proto.TelemetryBatch, labeler boundary.Labeler) []LabelExplanation {
	var out []LabelExplanation
	add := func(field, original, masked string) {
		if original == "" {
			return
		}
		explanation := LabelExplanation{Field: field, Original: original, Sent: masked}
		if label, ok := labeler.Label(original); ok {
			explanation.EvidenceLabel = &label
		} else {
			explanation.Withheld = true
		}
		out = append(out, explanation)
	}
	for i := range originals {
		for j, supply := range originals[i].Supplies {
			add("supply_name", supply.SupplyName, sent[i].Supplies[j].SupplyName)
		}
		for j, status := range originals[i].Statuses {
			add("status_detail", status.Detail, sent[i].Statuses[j].Detail)
			for k, alert := range status.Alerts {
				add(fmt.Sprintf("status_alert[%s]", alert.Source), alert.Description, sent[i].Statuses[j].Alerts[k].Description)
			}
		}
		for j, alert := range originals[i].Alerts {
			add("alert_description", alert.Description, sent[i].Alerts[j].Description)
		}
	}
	return out
}

func DryRunDeadline(ctx context.Context, hosts int) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, time.Duration(max(hosts, 1))*10*time.Second+time.Minute)
}
