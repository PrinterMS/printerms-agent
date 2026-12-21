package agent

import (
	"context"
	"log/slog"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

// ADR-0645
func (a *Agent) guardOptions(mode boundary.Mode, sysObjectID string, printer bool) boundary.Options {
	seed := boundary.Identity{Printer: printer}
	if oid, err := boundary.ParseOID(sysObjectID); err == nil {
		seed.SysObjectID = oid
	}
	return boundary.Options{Mode: mode, Seed: seed, EnterpriseSubtree: a.cfg.EnterpriseSubtree()}
}

func (a *Agent) dialGuarded(ctx context.Context, d *device, opts boundary.Options, cfg snmp.Config) (snmp.Session, error) {
	if a.dialFn != nil {
		sess, err := a.dialFn(d)
		if err != nil {
			return nil, err
		}
		return boundary.NewGuard(sess, opts), nil
	}
	cfg.Context = ctx
	guard, err := boundary.DialSNMP(boundary.SNMPDial{Config: cfg, Guard: opts, RequestsPerSecond: a.cfg.MaxSNMPRequestsPerSecond()})
	if err != nil {
		return nil, err
	}
	return guard, nil
}

func reportBoundaryEvents(log *slog.Logger) {
	boundary.SetReporter(func(e boundary.Event) {
		log.Info("collection boundary", slog.String("mode", e.Mode.String()), slog.String("operation", e.Op),
			slog.String("oid", e.OID), slog.String("port", e.Port), slog.String("verdict", e.Verdict.String()))
	})
}

// ADR-0645
func (a *Agent) reportBoundary(health *proto.AgentHealth) {
	health.BoundaryVersion = boundary.Version
	health.CollectionChannels = a.cfg.CollectionChannels()
	health.CollectionFlags = &proto.CollectionFlags{
		EnterpriseSubtree: a.cfg.EnterpriseSubtree(), Labels: a.cfg.ClearLabels(),
		Survey: a.cfg.SurveyAllowed(), ReportPrinterAddress: a.cfg.ReportPrinterAddress(),
	}
	health.LedgerState = a.ledger.State()
}
