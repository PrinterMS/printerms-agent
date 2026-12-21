package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/modeldefs"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/snmpfixture"
)

func main() {
	host := flag.String("host", "", "printer IP or DNS name (never written to the fixture)")
	id := flag.String("id", "", "sanitized fixture ID")
	firmware := flag.String("firmware", "", "firmware version shown by the printer")
	definition := flag.String("definition", "", "optional unsigned single-definition JSON used only for this lab capture")
	output := flag.String("out", "", "new JSON output path (existing files are never overwritten)")
	version := flag.String("version", "v2c", "SNMP version: v1, v2c, or v3")
	timeout := flag.Duration("timeout", 5*time.Second, "per-request SNMP timeout")
	retries := flag.Int("retries", 1, "SNMP retries (0-3)")
	flag.Parse()

	options := captureOptions{
		host: *host, id: *id, firmware: *firmware, output: *output,
		definitionPath: *definition, version: snmp.Version(*version), timeout: *timeout, retries: *retries,
	}
	if err := capture(options); err != nil {
		fmt.Fprintln(os.Stderr, "fixture capture:", err)
		os.Exit(1)
	}
	fmt.Printf("captured draft written to %s; review every string and add independent expectations before certification\n", options.output)
}

type captureOptions struct {
	host           string
	id             string
	firmware       string
	output         string
	definitionPath string
	version        snmp.Version
	timeout        time.Duration
	retries        int
}

func capture(options captureOptions) error {
	if strings.TrimSpace(options.host) == "" || strings.TrimSpace(options.id) == "" || strings.TrimSpace(options.firmware) == "" || strings.TrimSpace(options.output) == "" {
		return errors.New("host, id, firmware, and out are required")
	}
	if options.timeout <= 0 || options.timeout > 30*time.Second {
		return errors.New("timeout must be greater than zero and at most 30s")
	}
	if options.retries < 0 || options.retries > 3 {
		return errors.New("retries must be between 0 and 3")
	}
	var definition *modeldefs.Definition
	if options.definitionPath != "" {
		loaded, err := loadDefinition(options.definitionPath)
		if err != nil {
			return err
		}
		definition = &loaded
	}
	config, err := dialConfig(options)
	if err != nil {
		return err
	}
	base, err := boundary.DialSNMP(boundary.SNMPDial{Config: config, Guard: boundary.Options{Mode: boundary.Audit, EnterpriseSubtree: true}})
	if err != nil {
		return err
	}
	recorder := snmpfixture.NewRecorder(base)
	defer func() { _ = recorder.Close() }()

	var baseline snmp.Baseline
	if definition == nil {
		baseline, err = snmp.CollectBaseline(recorder)
	} else {
		baseline, err = snmp.CollectBaselineScalars(recorder)
	}
	if err != nil {
		return fmt.Errorf("collect baseline: %w", err)
	}
	selection := modeldefs.Selection{
		CounterStrategy: "builtin:auto", TonerStrategy: "builtin:auto", ErrorStrategy: "builtin:standard",
	}
	if definition != nil {
		resolved, matched, resolveErr := modeldefs.ResolveDefinition(*definition, modeldefs.Identity{
			Manufacturer: baseline.Manufacturer, Model: baseline.Model, Firmware: options.firmware,
			SysObjectID: baseline.SysObjectID, SysDescr: baseline.SysDescr,
		})
		if resolveErr != nil {
			return fmt.Errorf("validate definition: %w", resolveErr)
		}
		if !matched {
			return errors.New("definition does not match the live printer identity")
		}
		selection = resolved
	}
	vendorCounters, _ := snmp.CollectVendorCountersWithDefinitions(
		recorder, baseline.Manufacturer, selection.CounterStrategy, selection.ScalarCounter,
		selection.IndexedCounter,
	)
	definedSerial := snmp.CollectDefinedSerial(recorder, selection.SerialOIDs)
	colorMode := snmp.DeviceColorModeUnknown
	if selection.TotalIsMono {
		colorMode = snmp.DeviceColorModeMonochromeCertified
	}
	_, _, _ = snmp.CollectSuppliesWithDefinitionsAndColorMode(
		recorder, baseline.Manufacturer, selection.TonerStrategy, selection.ScalarToners,
		selection.IndexedToner, colorMode,
	)
	_, _ = snmp.CollectStatusWithDefinitions(
		recorder, selection.ErrorStrategy, selection.ScalarErrors, selection.IndexedError,
	)

	model := strings.TrimSpace(baseline.Model)
	if model == "" {
		model = strings.TrimSpace(vendorCounters.Model)
	}
	device := snmpfixture.Device{
		Manufacturer: strings.TrimSpace(baseline.Manufacturer),
		Model:        model,
		Firmware:     strings.TrimSpace(options.firmware),
		Serial:       "SANITIZED-" + options.id,
	}
	fixture := recorder.Fixture(options.id, device, time.Now(), baseline.Serial, vendorCounters.Serial, definedSerial)
	fixture.Definition = definition
	if err := fixture.Validate(); err != nil {
		return fmt.Errorf("captured fixture is invalid: %w", err)
	}
	return writeExclusive(options.output, fixture)
}

func loadDefinition(path string) (modeldefs.Definition, error) {
	file, err := os.Open(path) //nolint:gosec // operator-selected offline lab input
	if err != nil {
		return modeldefs.Definition{}, fmt.Errorf("open definition: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return modeldefs.Definition{}, fmt.Errorf("stat definition: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > modeldefs.MaxDefinitionBytes {
		return modeldefs.Definition{}, fmt.Errorf("definition must be a regular file of at most %d bytes", modeldefs.MaxDefinitionBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(file, modeldefs.MaxDefinitionBytes+1))
	if err != nil {
		return modeldefs.Definition{}, fmt.Errorf("read definition: %w", err)
	}
	return modeldefs.DecodeDefinition(raw)
}

func dialConfig(options captureOptions) (snmp.Config, error) {
	config := snmp.Config{
		Host: options.host, Port: 161, Version: options.version,
		Timeout: options.timeout, Retries: options.retries, MaxRepetitions: 15,
	}
	switch options.version {
	case snmp.V1, snmp.V2c:
		config.Community = os.Getenv("DCA_CAPTURE_SNMP_COMMUNITY")
	case snmp.V3:
		config.V3 = &snmp.V3Credentials{
			Username:       os.Getenv("DCA_CAPTURE_SNMP_V3_USERNAME"),
			ContextName:    os.Getenv("DCA_CAPTURE_SNMP_V3_CONTEXT_NAME"),
			AuthProtocol:   os.Getenv("DCA_CAPTURE_SNMP_V3_AUTH_PROTOCOL"),
			AuthPassphrase: os.Getenv("DCA_CAPTURE_SNMP_V3_AUTH_PASSPHRASE"),
			PrivProtocol:   os.Getenv("DCA_CAPTURE_SNMP_V3_PRIV_PROTOCOL"),
			PrivPassphrase: os.Getenv("DCA_CAPTURE_SNMP_V3_PRIV_PASSPHRASE"),
		}
	default:
		return snmp.Config{}, fmt.Errorf("unsupported SNMP version %q", options.version)
	}
	return config, nil
}

func writeExclusive(path string, fixture snmpfixture.Fixture) error {
	raw, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		return fmt.Errorf("encode fixture: %w", err)
	}
	raw = append(raw, '\n')
	file, err := atomicfile.CreatePrivateExclusive(path)
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(raw); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync output: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close output: %w", err)
	}
	remove = false
	return nil
}
