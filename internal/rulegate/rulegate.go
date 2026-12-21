package rulegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

// ADR-0108
const MinCapturedDevices = 2

type Result struct {
	ID        string
	Certified int
	Captured  int
}

// ADR-0108
func Check(definitionsDir, corpusDir string) ([]Result, error) {
	definitions, err := loadDefinitions(definitionsDir)
	if err != nil {
		return nil, err
	}
	if len(definitions) == 0 {
		return nil, nil
	}
	if err := compileTogether(definitions); err != nil {
		return nil, err
	}
	fixtures, err := loadFixtures(corpusDir)
	if err != nil {
		return nil, err
	}
	results := make([]Result, 0, len(definitions))
	var failures []string
	for _, definition := range definitions {
		result := Result{ID: definition.ID}
		devices := map[string]struct{}{}
		for _, fixture := range fixtures {
			if fixture.Definition == nil || !reflect.DeepEqual(*fixture.Definition, definition) {
				continue
			}
			switch fixture.Evidence.Level {
			case "certified":
				result.Certified++
			case "captured":
				devices[deviceKey(fixture)] = struct{}{}
			}
		}
		result.Captured = len(devices)
		if result.Certified == 0 && result.Captured < MinCapturedDevices {
			failures = append(failures, fmt.Sprintf(
				"%s: needs one certified fixture or captured fixtures from %d devices embedding this exact rule; has %d certified, %d captured",
				definition.ID, MinCapturedDevices, result.Certified, result.Captured))
			continue
		}
		results = append(results, result)
	}
	if len(failures) > 0 {
		return nil, errors.New(strings.Join(failures, "\n"))
	}
	return results, nil
}

// ADR-0108
func deviceKey(fixture snmpfixture.Fixture) string {
	if reference := strings.TrimSpace(fixture.Evidence.CounterReferenceID); reference != "" {
		return "ref:" + reference
	}
	return "fixture:" + fixture.ID
}

func loadDefinitions(directory string) ([]modeldefs.Definition, error) {
	paths, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	sort.Strings(paths)
	seen := map[string]string{}
	definitions := make([]modeldefs.Definition, 0, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		definition, err := modeldefs.DecodeDefinition(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		if want := definition.ID + ".json"; filepath.Base(path) != want {
			return nil, fmt.Errorf("%s: file name must be %s", filepath.Base(path), want)
		}
		if previous, exists := seen[definition.ID]; exists {
			return nil, fmt.Errorf("%s: id %q already used by %s", filepath.Base(path), definition.ID, previous)
		}
		seen[definition.ID] = filepath.Base(path)
		definitions = append(definitions, definition)
	}
	return definitions, nil
}

// ADR-0108
func compileTogether(definitions []modeldefs.Definition) error {
	now := time.Now().UTC()
	payload, err := json.Marshal(modeldefs.Bundle{
		SchemaVersion: modeldefs.BundleSchemaVersion,
		Sequence:      1,
		Version:       "rulegate-check",
		IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:     now.Add(24 * time.Hour).Format(time.RFC3339),
		Definitions:   definitions,
	})
	if err != nil {
		return err
	}
	if _, err := modeldefs.ValidatePayload(payload, now); err != nil {
		return fmt.Errorf("rules do not compile as one bundle: %w", err)
	}
	return nil
}

func loadFixtures(directory string) ([]snmpfixture.Fixture, error) {
	paths, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return nil, fmt.Errorf("list fixtures: %w", err)
	}
	fixtures := make([]snmpfixture.Fixture, 0, len(paths))
	for _, path := range paths {
		fixture, err := snmpfixture.Load(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		fixtures = append(fixtures, fixture)
	}
	return fixtures, nil
}

// ADR-0108
func CheckShadow(shadowDir, definitionsDir string) ([]string, error) {
	trials, err := loadDefinitions(shadowDir)
	if err != nil {
		return nil, err
	}
	if len(trials) == 0 {
		return nil, nil
	}
	if err := compileTogether(trials); err != nil {
		return nil, err
	}
	active, err := loadDefinitions(definitionsDir)
	if err != nil {
		return nil, err
	}
	activeIDs := make(map[string]struct{}, len(active))
	for _, definition := range active {
		activeIDs[definition.ID] = struct{}{}
	}
	ids := make([]string, 0, len(trials))
	for _, trial := range trials {
		if _, exists := activeIDs[trial.ID]; exists {
			return nil, fmt.Errorf("%s: id is already an active rule; give the trial its own id", trial.ID)
		}
		ids = append(ids, trial.ID)
	}
	return ids, nil
}
