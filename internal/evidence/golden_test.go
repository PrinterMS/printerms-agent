package evidence

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

const goldenPath = "testdata/evidence-wire-v1.golden.json"

type goldenFile struct {
	LabelKeyHex       string          `json:"label_key_hex"`
	HeartbeatHealth   json.RawMessage `json:"heartbeat_health"`
	HeartbeatResponse json.RawMessage `json:"heartbeat_response"`
	EvidencePlan      json.RawMessage `json:"evidence_plan"`
	TelemetryBatch    json.RawMessage `json:"telemetry_batch"`
}

func loadGoldenFile(t *testing.T) (goldenFile, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.FromSlash(goldenPath))
	if err != nil {
		t.Fatal(err)
	}
	var g goldenFile
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(g.LabelKeyHex)
	if err != nil || len(key) != boundary.LabelKeyBytes {
		t.Fatalf("label key: %v", err)
	}
	return g, key
}

func goldenPrinter() *fakePrinter {
	ricoh := "1.3.6.1.4.1.367.3.2.1."
	return &fakePrinter{values: []snmp.Value{
		text("1.3.6.1.2.1.1.1.0", "RICOH MP 501 1.28 / RICOH Network Printer C model"),
		objectID("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.367.1.1"),
		integer("1.3.6.1.2.1.1.3.0", snmp.TypeTimeTicks, 8640000),
		text("1.3.6.1.2.1.1.5.0", "synthetic-name"),
		{OID: "1.3.6.1.2.1.2.2.1.6.1", Type: snmp.TypeOctetString, Bytes: []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}},
		objectID("1.3.6.1.2.1.25.3.2.1.2.1", "1.3.6.1.2.1.25.3.1.5"),
		objectID("1.3.6.1.2.1.25.3.2.1.4.1", "1.3.6.1.4.1.367.1.1"),
		{OID: "1.3.6.1.2.1.25.3.5.1.2.1", Type: snmp.TypeOctetString, Bytes: []byte{0x00}},
		text("1.3.6.1.2.1.43.5.1.1.17.1", "Z999ZZ00001"),
		integer("1.3.6.1.2.1.43.10.2.1.4.1.1", snmp.TypeCounter32, 123456),
		text("1.3.6.1.2.1.43.11.1.1.6.1.1", "Black  Toner"),
		integer("1.3.6.1.2.1.43.11.1.1.9.1.1", snmp.TypeInteger, 40),
		text("1.3.6.1.2.1.43.16.5.1.2.1.1", "SC542 Hívja a szervizt: Kovács Péter"),
		text("1.3.6.1.2.1.43.18.1.1.8.1.1", "Service call SC542"),
		text(ricoh+"2.19.5.1.6.1", "Total"),
		integer(ricoh+"2.19.5.1.9.1", snmp.TypeInteger, 123456),
		text(ricoh+"2.24.1.1.3.1", "Kovács Péter"),
		text(ricoh+"2.24.1.1.3.2", "Pénzügy osztály"),
		integer(ricoh+"2.24.1.1.5.1", snmp.TypeInteger, 2345),
		integer(ricoh+"2.24.1.1.5.2", snmp.TypeInteger, 6789),
		integer(ricoh+"2.24.1.1.6.1", snmp.TypeInteger, 1),
		{OID: ricoh + "6.1.1.4.0", Type: snmp.TypeIPAddress, Bytes: []byte("192.0.2.50")},
		{OID: ricoh + "6.1.1.9.0", Type: snmp.TypeCounter64, Overflow: true},
	}}
}

func goldenIPP(context.Context, []string) ([]printeripp.EvidenceAttribute, error) {
	n := int64(123456)
	serial, reason, marker := "Z999ZZ00001", "toner-low-warning", "Black Toner"
	return []printeripp.EvidenceAttribute{
		{Name: "printer-impressions-completed", Values: []printeripp.EvidenceValue{{Int: &n}}},
		{Name: "printer-serial-number", Values: []printeripp.EvidenceValue{{Text: &serial}}},
		{Name: "printer-state-reasons", Values: []printeripp.EvidenceValue{{Text: &reason, Keyword: true}}},
		{Name: "marker-names", Values: []printeripp.EvidenceValue{{Text: &marker}}},
	}, nil
}

func TestGoldenBatchIsBuiltByTheCollector(t *testing.T) {
	g, key := loadGoldenFile(t)
	var want struct {
		AgentVersion string            `json:"agent_version"`
		Platform     string            `json:"platform"`
		Architecture string            `json:"architecture"`
		BatchID      string            `json:"batch_id"`
		CapturedAt   time.Time         `json:"captured_at"`
		Evidence     []json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(g.TelemetryBatch, &want); err != nil {
		t.Fatal(err)
	}
	var golden Reading
	if err := json.Unmarshal(want.Evidence[0], &golden); err != nil {
		t.Fatal(err)
	}
	labeler := boundary.NewLabeler(key, true)
	collector := NewCollector(labeler)
	collector.Budgets.Read.PassBindings = 20
	ricoh := "1.3.6.1.4.1.367.3.2.1."
	pass := Pass{
		Device: golden.Device, Mode: ModeRead, Manifest: golden.Manifest, CapturedAt: golden.Snapshot.CapturedAt,
		SNMP: unguarded{goldenPrinter(), boundary.Identity{
			SysObjectID: boundary.MustOID("1.3.6.1.4.1.367.1.1"), HrDeviceIDs: mustOIDs("1.3.6.1.4.1.367.1.1"), Printer: true,
		}},
		IPP: goldenIPP,
		Effective: Effective{
			PlanID: golden.PlanID, Channels: []string{boundary.ChannelSNMP, boundary.ChannelIPP},
			Walks: mustOIDs("1.3.6.1.2.1.1", "1.3.6.1.2.1.43", ricoh+"2.19.5.1", ricoh+"2.24.1.1"),
			Gets:  append(slices.Clone(DailyGets), ricoh+"6.1.1.4.0", ricoh+"6.1.1.9.0"),
			IPP:   []string{"printer-impressions-completed", "printer-serial-number", "printer-state-reasons", "marker-names"},
		},
	}
	outcome, err := collector.Collect(context.Background(), pass)
	if err != nil {
		t.Fatal(err)
	}
	reading := outcome.Reading
	reading.Channels = append(reading.Channels, boundary.ChannelWeb)
	reading.Snapshot.HTTP = goldenWeb(labeler)
	reading.Snapshot.HTTPPages = []HTTPPage{{Entry: "ricoh.counter", State: StateComplete}, {Entry: "ricoh.status", State: "auth_required"}}
	batch, err := Batch(proto.TelemetryBatch{
		AgentVersion: want.AgentVersion, Platform: want.Platform, Architecture: want.Architecture,
		BatchID: want.BatchID, CapturedAt: want.CapturedAt,
	}, []Reading{reading})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	var got, expected any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(g.TelemetryBatch, &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("collector batch differs from the golden fixture\n got %s\nwant %s", encoded, g.TelemetryBatch)
	}
}

func goldenWeb(labeler boundary.Labeler) []HTTPValue {
	label := func(s string) boundary.Label {
		l, _ := labeler.Label(s)
		return l
	}
	n1, n2, n3 := int64(123456), int64(23456), int64(2345)
	return []HTTPValue{
		{Entry: "ricoh.counter", Label: []boundary.Label{label("Zählerstand gesamt")}, Int: &n1},
		{Entry: "ricoh.counter", Label: []boundary.Label{label("Kopierer"), label("Schwarz/Weiß")}, Int: &n2},
		{Entry: "ricoh.counter", Label: []boundary.Label{label("Kovács Péter")}, Int: &n3},
	}
}

func TestGoldenPlanAndHeartbeatAnswerDecodeStrictly(t *testing.T) {
	g, _ := loadGoldenFile(t)
	plan, err := DecodePlan(g.EvidencePlan, time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if plan.ID != "sha256:a52ac5ca71eaa180f17204022c2da59db860fe82ab7bd29150c8ff4f3b1de291" || plan.Rejected != 2 {
		t.Fatalf("plan = %+v; the web entry and the manufacturer walk outside the daily read are rejected", plan)
	}
	effective := plan.For(Target{Serial: "Z999ZZ00001", SysObjectID: "1.3.6.1.4.1.367.1.1", Model: "MP 501", Firmware: "1.28"},
		boundary.Channels, true)
	if len(effective.Walks) != 1 || effective.Walks[0].String() != "1.3.6.1.2.1.43.10.2.1" || len(effective.Gets) != 0 || len(effective.Skips) != 1 || len(effective.IPP) != 2 || !effective.Survey ||
		effective.Cadence != 24*time.Hour || !reflect.DeepEqual(effective.Channels, []string{"snmp", "ipp"}) {
		t.Fatalf("effective = %+v", effective)
	}
	if _, err := DecodePlan(g.EvidencePlan, time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("an expired plan must be refused")
	}
	var answer proto.EvidenceHeartbeatResponse
	if err := json.Unmarshal(g.HeartbeatResponse, &answer); err != nil || !answer.Evidence || answer.EvidencePlanDigest != plan.ID {
		t.Fatalf("heartbeat answer = %+v, %v", answer, err)
	}
}
