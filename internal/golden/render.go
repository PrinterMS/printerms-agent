package golden

//go:generate go test ./generate -run ^TestGenerateFixtures$ -generate -count=1 -v

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/devicewalk"
	"github.com/PrinterMS/printerms-agent/internal/discovery"
	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/evidence"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/precheck"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

var (
	fixedTime   = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	LabelKey    = bytes.Repeat([]byte{0x5a}, boundary.LabelKeyBytes)
	PrinterHost = "192.0.2.10"
)

const (
	PathLegacy         = "legacy"
	PathEvidenceRead   = "evidence-read"
	PathEvidenceSurvey = "evidence-survey"
	PathDeviceWalk     = "device-walk"
	PathCheck          = "check"
)

var Paths = []string{PathLegacy, PathEvidenceRead, PathEvidenceSurvey, PathDeviceWalk, PathCheck}

type Input struct {
	Device      snmpfixture.Device
	Definition  *modeldefs.Definition
	SysObjectID string
	SysDescr    string
}

func InputOf(fixture snmpfixture.Fixture) Input {
	in := Input{Device: fixture.Device, Definition: fixture.Definition}
	session, err := snmpfixture.NewSession(fixture)
	if err != nil {
		return in
	}
	pdus, err := session.Get([]string{snmp.OIDSysObjectID, snmp.OIDSysDescr})
	if err != nil {
		return in
	}
	for _, pdu := range pdus {
		switch trimDot(pdu.OID) {
		case snmp.OIDSysObjectID:
			in.SysObjectID = string(pdu.Bytes)
		case snmp.OIDSysDescr:
			in.SysDescr = string(pdu.Bytes)
		}
	}
	return in
}

func readCheck(ctx context.Context, sess snmp.Session) ([]byte, error) {
	dial := func(snmp.Config) (snmp.Session, error) { return sess, nil }
	report := precheck.Run(ctx, precheck.Options{
		Language: displaylanguage.English, Prober: discovery.NewProber(dial, []string{"public"}, nil, time.Second, 0),
		Dial: dial, Timeout: time.Second, Concurrency: 1,
	}, []string{PrinterHost + "/32"}, []string{PrinterHost}, "golden", fixedTime)
	return Encode(report)
}

func Render(ctx context.Context, path string, in Input, sess snmp.Session) ([]byte, error) {
	switch path {
	case PathLegacy:
		return readLegacy(sess, in)
	case PathEvidenceRead:
		return readEvidence(ctx, in, sess, evidence.ModeRead)
	case PathEvidenceSurvey:
		return readEvidence(ctx, in, sess, evidence.ModeSurvey)
	case PathDeviceWalk:
		return readDeviceWalk(ctx, in, sess)
	case PathCheck:
		return readCheck(ctx, sess)
	default:
		return nil, fmt.Errorf("unknown path %q", path)
	}
}

type evidenceResult struct {
	Error       string            `json:"error,omitempty"`
	Cursor      string            `json:"cursor"`
	Finished    bool              `json:"finished"`
	Silent      bool              `json:"silent"`
	IPPAnswered bool              `json:"ipp_answered"`
	Reading     *evidence.Reading `json:"reading,omitempty"`
}

func guardSeed(in Input) boundary.Identity {
	seed := boundary.Identity{Printer: true}
	if oid, err := boundary.ParseOID(in.SysObjectID); err == nil {
		seed.SysObjectID = oid
	}
	return seed
}

func probedDevice(ctx context.Context, in Input, sess snmp.Session) evidence.Device {
	device := evidence.Device{Serial: in.Device.Serial, IP: PrinterHost}
	dial := func(snmp.Config) (snmp.Session, error) { return sess, nil }
	id, err := discovery.NewProber(dial, []string{"public"}, nil, time.Second, 0).Probe(ctx, PrinterHost)
	if err != nil || id == nil {
		return device
	}
	device.Manufacturer, device.Model, device.Firmware = id.Manufacturer, id.Model, id.Firmware
	return device
}

func readEvidence(ctx context.Context, in Input, sess snmp.Session, mode string) ([]byte, error) {
	collector := evidence.NewCollector(boundary.NewLabeler(LabelKey, true))
	collector.Now = func() time.Time { return fixedTime }
	collector.Sleep = func(context.Context, time.Duration) error { return nil }
	guard := boundary.NewGuard(sess, boundary.Options{Mode: boundary.Audit, Seed: guardSeed(in), EnterpriseSubtree: true})
	device := probedDevice(ctx, in, sess)
	target := evidence.Target{Serial: device.Serial, SysObjectID: in.SysObjectID, Model: device.Model, Firmware: device.Firmware}
	outcome, err := collector.Collect(ctx, evidence.Pass{
		Device:     device,
		Mode:       mode,
		Effective:  evidence.CompiledDefault().For(target, boundary.Channels, true),
		SNMP:       guard.Evidence(false),
		Manifest:   evidence.ManifestDigest,
		CapturedAt: fixedTime,
	})
	result := evidenceResult{
		Error: errorText(err), Cursor: outcome.Cursor, Finished: outcome.Finished, Silent: outcome.Silent, IPPAnswered: outcome.IPPAnswered,
	}
	if err == nil {
		result.Reading = &outcome.Reading
	}
	return Encode(result)
}

type deviceWalkResult struct {
	Error   string               `json:"error,omitempty"`
	Stats   devicewalk.Stats     `json:"stats"`
	Fixture *snmpfixture.Fixture `json:"fixture,omitempty"`
}

var walkDigest = regexp.MustCompile(`hmac=[0-9a-f]{16}`)

func readDeviceWalk(ctx context.Context, in Input, sess snmp.Session) ([]byte, error) {
	guard := boundary.NewGuard(sess, boundary.Options{Mode: boundary.Enforce, Seed: guardSeed(in), EnterpriseSubtree: true})
	fixture, stats, err := devicewalk.Walk(ctx, guard, devicewalk.Identity{
		Manufacturer: in.Device.Manufacturer, Model: in.Device.Model, Firmware: in.Device.Firmware,
		Serial: in.Device.Serial, SysObjectID: in.SysObjectID,
	}, "golden-device-walk", fixedTime)
	stats.DurationMillis = 0
	result := deviceWalkResult{Error: errorText(err), Stats: stats}
	if err == nil {
		result.Fixture = &fixture
	}
	encoded, encodeErr := Encode(result)
	if encodeErr != nil {
		return nil, encodeErr
	}
	return walkDigest.ReplaceAll(encoded, []byte("hmac=varies")), nil
}

func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func Diff(got, want []byte) string {
	gotLines, wantLines := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	first := 0
	for first < len(gotLines) && first < len(wantLines) && gotLines[first] == wantLines[first] {
		first++
	}
	lastGot, lastWant := len(gotLines)-1, len(wantLines)-1
	for lastGot > first && lastWant > first && gotLines[lastGot] == wantLines[lastWant] {
		lastGot--
		lastWant--
	}
	var b strings.Builder
	start := max(first-3, 0)
	for i := start; i < first; i++ {
		fmt.Fprintf(&b, "  %5d   %s\n", i+1, wantLines[i])
	}
	for i := first; i <= lastWant && i < len(wantLines) && i-first < 40; i++ {
		fmt.Fprintf(&b, "- %5d   %s\n", i+1, wantLines[i])
	}
	for i := first; i <= lastGot && i < len(gotLines) && i-first < 40; i++ {
		fmt.Fprintf(&b, "+ %5d   %s\n", i+1, gotLines[i])
	}
	return b.String()
}

var fixtureGlobs = []string{"internal/snmp/testdata/corpus/*.json", "internal/golden/testdata/fixtures/*.json"}

func LoadFixtures(moduleRoot string) ([]snmpfixture.Fixture, error) {
	var out []snmpfixture.Fixture
	seen := map[string]string{}
	for _, pattern := range fixtureGlobs {
		paths, err := filepath.Glob(filepath.Join(moduleRoot, filepath.FromSlash(pattern)))
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			fixture, err := snmpfixture.Load(path)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if previous, duplicate := seen[fixture.ID]; duplicate {
				return nil, fmt.Errorf("fixture id %s is used by %s and %s", fixture.ID, previous, path)
			}
			seen[fixture.ID] = path
			out = append(out, fixture)
		}
	}
	slices.SortFunc(out, func(a, b snmpfixture.Fixture) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func Check(goldenFile string, got []byte, update bool) error {
	if update {
		if err := os.MkdirAll(filepath.Dir(goldenFile), 0o755); err != nil {
			return err
		}
		return os.WriteFile(goldenFile, got, 0o644)
	}
	want, err := os.ReadFile(goldenFile)
	if err != nil {
		return fmt.Errorf("%w (run the test with -update to write it)", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("output differs from %s (rerun with -update only if the change is intended)\n%s", goldenFile, Diff(got, want))
	}
	return nil
}
