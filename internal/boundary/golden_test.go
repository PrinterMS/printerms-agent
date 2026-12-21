package boundary

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const goldenPath = "../evidence/testdata/evidence-wire-v1.golden.json"

type goldenBinding struct {
	OID   string   `json:"o"`
	Class string   `json:"t"`
	Label *Label   `json:"l"`
	Codes []string `json:"c"`
}

type goldenFixture struct {
	LabelKeyHex     string          `json:"label_key_hex"`
	HeartbeatHealth json.RawMessage `json:"heartbeat_health"`
	TelemetryBatch  struct {
		Evidence []struct {
			Boundary int `json:"boundary"`
			Snapshot struct {
				SNMP []goldenBinding `json:"snmp"`
				HTTP []struct {
					Labels []Label `json:"l"`
				} `json:"http"`
			} `json:"snapshot"`
		} `json:"evidence"`
	} `json:"telemetry_batch"`
}

func loadGolden(t *testing.T) (goldenFixture, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.FromSlash(goldenPath))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var g goldenFixture
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("decode golden fixture: %v", err)
	}
	key, err := hex.DecodeString(g.LabelKeyHex)
	if err != nil || len(key) != LabelKeyBytes {
		t.Fatalf("golden label key = %q, %v", g.LabelKeyHex, err)
	}
	return g, key
}

func TestGoldenLabelsFollowTheSharedStringRules(t *testing.T) {
	g, key := loadGolden(t)
	labeler := NewLabeler(key, true)
	sources := map[string]string{
		"1.3.6.1.2.1.43.11.1.1.6.1.1":        "Black  Toner",
		"1.3.6.1.4.1.367.3.2.1.2.19.5.1.6.1": "Total",
		"1.3.6.1.4.1.367.3.2.1.2.24.1.1.3.1": "Kovács Péter",
		"1.3.6.1.4.1.367.3.2.1.2.24.1.1.3.2": "Pénzügy osztály",
	}
	checked := 0
	for _, binding := range g.TelemetryBatch.Evidence[0].Snapshot.SNMP {
		if binding.Class != ClassLabel {
			continue
		}
		source, ok := sources[binding.OID]
		if !ok {
			t.Fatalf("golden label %s has no synthetic source in this test", binding.OID)
		}
		got, kept := labeler.Label(source)
		if !kept || !reflect.DeepEqual(got, *binding.Label) {
			t.Errorf("Label(%q) = %+v, %v; golden %+v", source, got, kept, *binding.Label)
		}
		checked++
	}
	if checked != len(sources) {
		t.Fatalf("checked %d golden SNMP labels, want %d", checked, len(sources))
	}
	webSources := [][]string{{"Zählerstand gesamt"}, {"Kopierer", "Schwarz/Weiß"}, {"Kovács Péter"}}
	for i, row := range g.TelemetryBatch.Evidence[0].Snapshot.HTTP {
		for j, want := range row.Labels {
			got, kept := labeler.Label(webSources[i][j])
			if !kept || !reflect.DeepEqual(got, want) {
				t.Errorf("web label %q = %+v, %v; golden %+v", webSources[i][j], got, kept, want)
			}
		}
	}
}

func TestGoldenCodeTokensComeFromDisplayText(t *testing.T) {
	g, _ := loadGolden(t)
	sources := map[string]string{
		"1.3.6.1.2.1.43.16.5.1.2.1.1": "SC542 Hívja a szervizt: Kovács Péter",
		"1.3.6.1.2.1.43.18.1.1.8.1.1": "Service call SC542",
	}
	checked := 0
	for _, binding := range g.TelemetryBatch.Evidence[0].Snapshot.SNMP {
		if binding.Class != ClassCode {
			continue
		}
		if got := Codes(sources[binding.OID]); !reflect.DeepEqual(got, binding.Codes) {
			t.Errorf("Codes(%q) = %v; golden %v", sources[binding.OID], got, binding.Codes)
		}
		oid := MustOID(binding.OID)
		if _, ok := underAny(oid, V1.CodeOIDs); !ok {
			t.Errorf("golden code binding %s is not on the compiled code list", binding.OID)
		}
		checked++
	}
	if checked != len(sources) {
		t.Fatalf("checked %d golden code bindings, want %d", checked, len(sources))
	}
}

func TestGoldenRedactedAndIdentityBindingsMatchTheCompiledLists(t *testing.T) {
	g, _ := loadGolden(t)
	evidence := g.TelemetryBatch.Evidence[0]
	var outside []string
	if evidence.Boundary != Version {
		t.Fatalf("golden boundary = %d, compiled Version = %d", evidence.Boundary, Version)
	}
	for _, binding := range evidence.Snapshot.SNMP {
		oid := MustOID(binding.OID)
		switch binding.Class {
		case ClassIdentity:
			if _, ok := underAny(oid, V1.IdentityOIDs); !ok {
				t.Errorf("golden id binding %s is not on the compiled identity list", binding.OID)
			}
		case ClassHex:
			if _, ok := underAny(oid, V1.BinaryOIDs); !ok {
				t.Errorf("golden hex binding %s is not on the compiled binary list", binding.OID)
			}
		}
		if V1.Judge(oid, V1.Enterprise(Identity{SysObjectID: MustOID("1.3.6.1.4.1.367.1.1"), Printer: true}, true)) != Allowed {
			outside = append(outside, binding.OID)
			if binding.Class != ClassRedacted {
				t.Errorf("golden binding %s carries a value from outside the compiled boundary", binding.OID)
			}
		}
	}
	if want := []string{"1.3.6.1.4.1.367.3.2.1.6.1.1.4.0", "1.3.6.1.4.1.367.3.2.1.6.1.1.9.0"}; !reflect.DeepEqual(outside, want) {
		t.Errorf("golden bindings outside the boundary = %v; only the two redacted wire examples %v may be", outside, want)
	}
	if !V1.ValueRedacted("1.3.6.1.2.1.1.5.0") {
		t.Error("sysName must be a redacted value class, as the golden fixture shows")
	}
}

func TestGoldenHeartbeatFieldsKeepTheirMeaning(t *testing.T) {
	g, _ := loadGolden(t)
	var health struct {
		BoundaryVersion    int      `json:"boundary_version"`
		CollectionChannels []string `json:"collection_channels"`
	}
	if err := json.Unmarshal(g.HeartbeatHealth, &health); err != nil {
		t.Fatal(err)
	}
	if health.BoundaryVersion != Version || !reflect.DeepEqual(health.CollectionChannels, Channels) {
		t.Fatalf("golden health = %+v, compiled version %d channels %v", health, Version, Channels)
	}
}
