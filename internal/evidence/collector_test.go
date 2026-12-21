package evidence

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func surveyPrinter() *fakePrinter {
	ricoh := "1.3.6.1.4.1.367.3.2.1."
	return &fakePrinter{values: []snmp.Value{
		text("1.3.6.1.2.1.1.1.0", "RICOH MP 501"),
		objectID("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.367.1.1"),
		objectID("1.3.6.1.2.1.25.3.2.1.2.1", "1.3.6.1.2.1.25.3.1.5"),
		objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.367.1.1"),
		integer("1.3.6.1.2.1.43.10.2.1.4.1.1", snmp.TypeCounter32, 123456),
		text("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black Toner"),
		integer("1.3.6.1.2.1.43.11.1.1.9.1.1", snmp.TypeInteger, 40),
		text(ricoh+"2.19.5.1.6.1", "Total"),
		integer(ricoh+"2.19.5.1.9.1", snmp.TypeInteger, 123456),
		integer(ricoh+"2.24.1.1.5.1", snmp.TypeInteger, 2345),
	}}
}

func surveyPass(printer *fakePrinter) Pass {
	return Pass{
		Device: Device{Serial: "Z999ZZ00001"}, Mode: ModeSurvey, Manifest: ManifestDigest, CapturedAt: planNow,
		SNMP:      guarded(printer, "1.3.6.1.4.1.367.1.1", true),
		Effective: CompiledDefault().For(Target{}, []string{boundary.ChannelSNMP}, true),
	}
}

func coverageStates(c []Coverage) []string {
	out := make([]string, 0, len(c))
	for _, r := range c {
		state := r.Root + " " + r.State
		if r.Budget {
			state += " budget"
		}
		out = append(out, state)
	}
	return out
}

func TestSurveyWalksEveryAllowedRootAndRecordsCoverage(t *testing.T) {
	collector := NewCollector(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	outcome, err := collector.Collect(context.Background(), surveyPass(surveyPrinter()))
	if err != nil || !outcome.Finished || outcome.Cursor != "" || outcome.Silent {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	snap := outcome.Reading.Snapshot
	want := []string{
		"1.3.6.1.2.1.1 complete", "1.3.6.1.2.1.25.3 complete", "1.3.6.1.2.1.43 complete", "1.3.6.1.4.1.2699.1.2 unsupported",
		"1.3.6.1.4.1.367.3.2.1.1 unsupported", "1.3.6.1.4.1.367.3.2.1.2 complete",
	}
	if got := coverageStates(snap.Coverage); !slices.Equal(got, want) {
		t.Fatalf("coverage = %v", got)
	}
	if snap.Stable == nil || !*snap.Stable || snap.Identity == nil || snap.Identity.PENSys != 367 ||
		!slices.Equal(snap.Identity.PENHR, []int64{367}) || len(snap.SNMP) != 10 {
		t.Fatalf("snapshot = %+v identity %+v", snap, snap.Identity)
	}
	if outcome.Reading.Cursor != "" || !slices.Equal(outcome.Reading.Channels, []string{"snmp"}) {
		t.Fatalf("reading = %+v", outcome.Reading)
	}
}

func TestSurveyStopsAtTheBudgetAndResumesFromTheCursor(t *testing.T) {
	collector := NewCollector(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	collector.Budgets.Survey.PassBindings = 5
	printer := surveyPrinter()
	first, err := collector.Collect(context.Background(), surveyPass(printer))
	if err != nil || first.Finished || first.Cursor != "1.3.6.1.2.1.43.10.2.1.4.1.1" {
		t.Fatalf("first = %+v, %v", first, err)
	}
	want := []string{
		"1.3.6.1.2.1.1 complete", "1.3.6.1.2.1.25.3 complete", "1.3.6.1.2.1.43 truncated budget",
		"1.3.6.1.4.1.2699.1.2 skipped budget", "1.3.6.1.4.1.367.3.2.1.1 skipped budget", "1.3.6.1.4.1.367.3.2.1.2 skipped budget",
	}
	if got := coverageStates(first.Reading.Snapshot.Coverage); !slices.Equal(got, want) || first.Reading.Cursor != first.Cursor {
		t.Fatalf("coverage = %v, cursor %q", got, first.Reading.Cursor)
	}
	pass := surveyPass(printer)
	pass.Cursor = first.Cursor
	collector.Budgets.Survey.PassBindings = 3000
	rest, err := collector.Collect(context.Background(), pass)
	if err != nil || !rest.Finished {
		t.Fatalf("rest = %+v, %v", rest, err)
	}
	want = []string{"1.3.6.1.2.1.43 complete", "1.3.6.1.4.1.2699.1.2 unsupported", "1.3.6.1.4.1.367.3.2.1.1 unsupported", "1.3.6.1.4.1.367.3.2.1.2 complete"}
	if got := coverageStates(rest.Reading.Snapshot.Coverage); !slices.Equal(got, want) || rest.Reading.Snapshot.SNMP[0].OID != "1.3.6.1.2.1.43.11.1.1.6.1.1" {
		t.Fatalf("coverage = %v, first %+v", got, rest.Reading.Snapshot.SNMP[0])
	}
}

func TestSurveyStopsOnAPrinterThatGoesSilent(t *testing.T) {
	collector := NewCollector(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	printer := surveyPrinter()
	printer.silentAt = "1.3.6.1.2.1.43.11.1.1.6.1.1"
	outcome, err := collector.Collect(context.Background(), surveyPass(printer))
	if err != nil || !outcome.Silent || outcome.Finished || outcome.Cursor != "1.3.6.1.2.1.43.10.2.1.4.1.1" {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	snap := outcome.Reading.Snapshot
	want := []string{
		"1.3.6.1.2.1.1 complete", "1.3.6.1.2.1.25.3 complete", "1.3.6.1.2.1.43 truncated",
		"1.3.6.1.4.1.2699.1.2 skipped", "1.3.6.1.4.1.367.3.2.1.1 skipped", "1.3.6.1.4.1.367.3.2.1.2 skipped",
	}
	if got := coverageStates(snap.Coverage); !slices.Equal(got, want) || snap.Stable != nil {
		t.Fatalf("coverage = %v, stable %v", got, snap.Stable)
	}
	if snap.Coverage[2].Last != "1.3.6.1.2.1.43.10.2.1.4.1.1" {
		t.Fatalf("truncated coverage must name the last OID: %+v", snap.Coverage[2])
	}
}

func TestDailyReadNarrowsToThePlanAndKeepsTheReadBudget(t *testing.T) {
	collector := NewCollector(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	var slept []time.Duration
	collector.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	collector.Budgets.Read.GetBatch = 3
	printer := surveyPrinter()
	plan, err := DecodePlan(planJSON(t, func(p map[string]any) {
		p["families"] = []any{map[string]any{
			"match": map[string]any{"sys_object_id": "1.3.6.1.4.1.367.1.1", "model": "", "firmware_token": ""},
			"snmp": map[string]any{"walk": []string{
				"1.3.6.1.4.1.367.3.2.1.2.19.5.1", "1.3.6.1.2.1.43.11.1.1.9", "1.3.6.1.2.1.43.10.2.1", "1.3.6.1.2.1.43.16.5.1",
				"1.3.6.1.2.1.1", "1.3.6.1.2.1.2.2.1.6.1", "1.3.6.1.2.1.25.3.5.1", "1.3.6.1.2.1.43.5.1.1.17.1",
			}, "skip": []string{"1.3.6.1.2.1.43.16.5.1"}},
		}}
	}), planNow)
	if err != nil || plan.Rejected != 1 {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	pass := surveyPass(printer)
	pass.Mode = ModeRead
	pass.Effective = plan.For(Target{SysObjectID: "1.3.6.1.4.1.367.1.1"}, []string{boundary.ChannelSNMP}, true)
	pass.IPP = func(context.Context, []string) ([]printeripp.EvidenceAttribute, error) {
		return nil, errors.New("closed")
	}
	pass.Effective.Channels = []string{boundary.ChannelSNMP, boundary.ChannelIPP}
	outcome, err := collector.Collect(context.Background(), pass)
	if err != nil || outcome.Silent || outcome.Reading.Cursor != "" || outcome.Reading.Snapshot.IPPState != StateFailed {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	want := []string{"1.3.6.1.2.1.43.10.2.1 complete", "1.3.6.1.2.1.43.11.1.1.9 complete"}
	if got := coverageStates(outcome.Reading.Snapshot.Coverage); !slices.Equal(got, want) {
		t.Fatalf("coverage = %v", got)
	}
	for _, request := range printer.requests {
		if strings.Contains(request, "1.3.6.1.4.1.367") || strings.Contains(request, "43.16.5.1") {
			t.Fatalf("the daily read asked for %q, which the compiled daily read or the plan's skip excludes", request)
		}
	}
	if len(slept) != 2 || slept[0] != 50*time.Millisecond {
		t.Fatalf("gets are paced at the read rate: %v", slept)
	}
	gets := 0
	for _, request := range printer.requests {
		if len(request) > 4 && request[:4] == "get " {
			gets++
		}
	}
	if gets != 4 {
		t.Fatalf("seven daily gets in batches of three plus the identity get: %v", printer.requests)
	}
	collector.Budgets.Read.PassBindings = 2
	cut, err := collector.Collect(context.Background(), pass)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cut.Reading.Snapshot.Coverage {
		if c.State != StateSkipped || !c.Budget {
			t.Fatalf("an exhausted read budget skips the walks: %v", coverageStates(cut.Reading.Snapshot.Coverage))
		}
	}
}

func TestIPPOnlyPassesAndEmptyPassesAreReported(t *testing.T) {
	collector := NewCollector(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	n := int64(42)
	pass := Pass{
		Device: Device{Serial: "Z999ZZ00001"}, Mode: ModeRead, CapturedAt: planNow,
		Effective: Effective{Channels: []string{boundary.ChannelIPP}, IPP: []string{"printer-impressions-completed"}},
		IPP: func(context.Context, []string) ([]printeripp.EvidenceAttribute, error) {
			return []printeripp.EvidenceAttribute{{Name: "printer-impressions-completed", Values: []printeripp.EvidenceValue{{Int: &n}}}}, nil
		},
	}
	outcome, err := collector.Collect(context.Background(), pass)
	if err != nil || !outcome.IPPAnswered || outcome.Reading.Snapshot.IPPState != StateComplete || len(outcome.Reading.Snapshot.IPP) != 1 ||
		outcome.Reading.Snapshot.Identity != nil || !slices.Equal(outcome.Reading.Channels, []string{"ipp"}) {
		t.Fatalf("outcome = %+v, %v", outcome, err)
	}
	pass.Effective.Channels = nil
	if _, err := collector.Collect(context.Background(), pass); err == nil {
		t.Fatal("a pass without an allowed channel collects nothing")
	}
}

func TestHeaderIdentityFollowsTheSystemDescriptionRule(t *testing.T) {
	collector := NewCollector(boundary.NewLabeler(make([]byte, boundary.LabelKeyBytes), true))
	cases := []struct {
		name string
		in   Device
		want Device
	}{
		{"kept and normalized", Device{Manufacturer: " Ricoh ", Model: "IM  C3000", Firmware: "1.07 / CIDATE 06/26/2020"},
			Device{Manufacturer: "Ricoh", Model: "IM C3000", Firmware: "1.07 / CIDATE 06/26/2020"}},
		{"address withheld", Device{Manufacturer: "Acme", Model: "Printer at 192.168.10.20", Firmware: "see http://fw.example.com"},
			Device{Manufacturer: "Acme"}},
		{"hostname and path withheld", Device{Model: "printer01.corp.example.com", Firmware: `C:\fw\build`},
			Device{}},
		{"control characters withheld", Device{Model: "IM\x01C3000"}, Device{}},
		{"cut to the server limits", Device{Manufacturer: strings.Repeat("a", 200), Model: strings.Repeat("é", 200)},
			Device{Manufacturer: strings.Repeat("a", MaxManufacturerBytes), Model: strings.Repeat("é", MaxIdentityBytes/2)}},
	}
	for _, c := range cases {
		pass := surveyPass(surveyPrinter())
		c.in.Serial, c.in.IP = "Z999ZZ00001", "192.0.2.10"
		pass.Device = c.in
		outcome, err := collector.Collect(context.Background(), pass)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		c.want.Serial, c.want.IP = "Z999ZZ00001", "192.0.2.10"
		if outcome.Reading.Device != c.want {
			t.Fatalf("%s: device = %+v, want %+v", c.name, outcome.Reading.Device, c.want)
		}
	}
}
