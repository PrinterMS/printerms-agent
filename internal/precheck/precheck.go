package precheck

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0106
const MaxHosts = 4096

const (
	StateMissing = "missing"
	StatePartial = "partial"
	StateFull    = "full"
)

type Metric struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// ADR-0106
type Printer struct {
	Address      string `json:"address"`
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Firmware     string `json:"firmware,omitempty"`
	Counters     Metric `json:"counters"`
	Toner        Metric `json:"toner"`
	Errors       Metric `json:"errors"`
}

func (p Printer) Overall() string {
	rank := map[string]int{StateMissing: 0, StatePartial: 1, StateFull: 2}
	worst := StateFull
	for _, metric := range []Metric{p.Counters, p.Toner, p.Errors} {
		if rank[metric.State] < rank[worst] {
			worst = metric.State
		}
	}
	return worst
}

// ADR-0106
type Report struct {
	Language     displaylanguage.Language `json:"language,omitempty"`
	GeneratedAt  time.Time                `json:"generated_at"`
	AgentVersion string                   `json:"agent_version"`
	Ranges       []string                 `json:"ranges"`
	Probed       int                      `json:"probed"`
	Requested    int                      `json:"requested"`
	TimedOut     bool                     `json:"timed_out,omitempty"`
	Printers     []Printer                `json:"printers"`
	Notice       string                   `json:"notice"`
}

func Hosts(spec string, language displaylanguage.Language) ([]string, []string, error) {
	messages := MessagesFor(language)
	var ranges, hosts []string
	seen := map[string]struct{}{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		expanded, err := discovery.Hosts(part)
		if err != nil {
			return nil, nil, fmt.Errorf(messages.InvalidRange, part)
		}
		ranges = append(ranges, part)
		for _, host := range expanded {
			if _, duplicate := seen[host]; duplicate {
				continue
			}
			seen[host] = struct{}{}
			hosts = append(hosts, host)
			if len(hosts) > MaxHosts {
				return nil, nil, fmt.Errorf(messages.HostLimit, MaxHosts)
			}
		}
	}
	if len(hosts) == 0 {
		return nil, nil, errors.New(messages.EmptyTargets)
	}
	return ranges, hosts, nil
}

type Options struct {
	Language    displaylanguage.Language
	Prober      *discovery.Prober
	Dial        discovery.Dialer
	V3          *snmp.V3Credentials
	Timeout     time.Duration
	Retries     int
	Concurrency int
}

// ADR-0106
func Run(ctx context.Context, options Options, ranges, hosts []string, agentVersion string, now time.Time) Report {
	language, _ := displaylanguage.Parse(string(options.Language))
	messages := MessagesFor(language)
	report := Report{Language: language, GeneratedAt: now.UTC(), AgentVersion: agentVersion, Ranges: ranges, Requested: len(hosts), Notice: messages.Notice}
	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 16
	}
	dial := options.Dial
	if dial == nil {
		dial = discovery.ProductionDialer
	}
	var started atomic.Int64
	options.Prober.SetWorkAuthorization(func(parent context.Context, _ printeripp.Target) (context.Context, context.CancelFunc, error) {
		started.Add(1)
		return parent, func() {}, nil
	})
	identities := options.Prober.Sweep(ctx, hosts, concurrency, 20*time.Millisecond)
	report.Probed = int(started.Load())
	evalCtx := ctx
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		report.TimedOut = true
		fresh, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		evalCtx = fresh
	}
	for _, identity := range identities {
		printer := Printer{Address: identity.Host, Manufacturer: identity.Manufacturer, Model: identity.Model, Firmware: identity.Firmware}
		if !identity.SNMPAvailable {
			report.Printers = append(report.Printers, unreadable(printer, messages.IPPOnly))
			continue
		}
		sess, err := dial(snmp.Config{
			Context: evalCtx, Host: identity.Host, Version: identity.Version, Community: identity.Community, V3: options.V3,
			Timeout: options.Timeout, Retries: options.Retries, MaxRepetitions: 10,
		})
		if err != nil {
			report.Printers = append(report.Printers, unreadable(printer, messages.SNMPFailed))
			continue
		}
		evaluate(sess, &printer, messages)
		_ = sess.Close()
		report.Printers = append(report.Printers, printer)
	}
	sort.Slice(report.Printers, func(i, j int) bool { return report.Printers[i].Address < report.Printers[j].Address })
	return report
}

func unreadable(printer Printer, detail string) Printer {
	missing := Metric{StateMissing, detail}
	printer.Counters, printer.Toner, printer.Errors = missing, missing, missing
	return printer
}

func evaluate(sess snmp.Session, printer *Printer, messages Messages) {
	printer.Counters = evaluateCounters(sess, printer.Manufacturer, messages)
	printer.Toner = evaluateToner(sess, printer.Manufacturer, messages)
	printer.Errors = evaluateErrors(sess, messages)
}

func evaluateCounters(sess snmp.Session, manufacturer string, messages Messages) Metric {
	baseline, _ := snmp.CollectCounters(sess)
	vendor, hasVendor := snmp.CollectVendorCounters(sess, manufacturer)
	switch {
	case hasVendor && vendor.Mono != nil && vendor.Color != nil:
		return Metric{StateFull, messages.CounterBreakdown}
	case hasVendor && vendor.Mono != nil:
		return Metric{StateFull, messages.CounterMono}
	case baseline.Total != nil || (hasVendor && vendor.Total != nil):
		return Metric{StatePartial, messages.CounterTotal}
	default:
		return Metric{StateMissing, messages.CounterMissing}
	}
}

func evaluateToner(sess snmp.Session, manufacturer string, messages Messages) Metric {
	supplies, err := snmp.CollectSuppliesFor(sess, manufacturer)
	if err != nil || len(supplies) == 0 {
		return Metric{StateMissing, messages.SupplyMissing}
	}
	withLevel, toners := 0, 0
	for _, supply := range supplies {
		if supply.Class != "toner" {
			continue
		}
		toners++
		if supply.Pct != nil {
			withLevel++
		}
	}
	switch {
	case toners > 0 && withLevel == toners:
		return Metric{StateFull, fmt.Sprintf(messages.TonerFull, toners)}
	case toners > 0:
		return Metric{StatePartial, fmt.Sprintf(messages.TonerPartial, toners, withLevel)}
	default:
		return Metric{StatePartial, messages.TonerAbsent}
	}
}

func evaluateErrors(sess snmp.Session, messages Messages) Metric {
	_, complete, err := snmp.CollectAlerts(sess)
	switch {
	case err != nil:
		return Metric{StateMissing, messages.AlertsMissing}
	case !complete:
		return Metric{StatePartial, messages.AlertsPartial}
	default:
		return Metric{StateFull, messages.AlertsFull}
	}
}
