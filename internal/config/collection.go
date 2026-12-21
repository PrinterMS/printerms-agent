package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
)

const (
	channelsNone         = "none"
	DefaultLedgerMaxMB   = 256
	DefaultLedgerMaxDays = 30
	maxLedgerMB          = 4096
	maxLedgerDays        = 365
	LedgerDirName        = "ledger"
)

func parseChannels(raw string) []string {
	if strings.EqualFold(strings.TrimSpace(raw), channelsNone) {
		return []string{}
	}
	channels := []string{}
	for _, part := range strings.Split(raw, ",") {
		if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
			channels = append(channels, part)
		}
	}
	return channels
}

func envSwitch(raw string) (*bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, fmt.Errorf("a DCA_COLLECTION_* or DCA_LEDGER_* switch is %q; use true or false", raw)
	}
	return &value, nil
}

func envInt(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("a DCA_COLLECTION_* or DCA_LEDGER_* number is %q; use a whole number", raw)
	}
	return value, nil
}

func on() *bool {
	value := true
	return &value
}

// ADR-0645
func (c *Config) collectionDefaults() {
	if c.Collection.Channels == nil {
		c.Collection.Channels = slices.Clone(boundary.Channels)
	}
	for i, channel := range c.Collection.Channels {
		c.Collection.Channels[i] = strings.ToLower(strings.TrimSpace(channel))
	}
	for _, flag := range []**bool{&c.Collection.EnterpriseSubtree, &c.Collection.Labels, &c.Collection.Survey, &c.Collection.ReportPrinterAddress, &c.Ledger.Enabled} {
		if *flag == nil {
			*flag = on()
		}
	}
	c.Collection.MaxSNMPRequestsPerSecond = boundary.RequestsPerSecond(boundary.V1.Budgets.Survey.RequestsPerSecond, c.Collection.MaxSNMPRequestsPerSecond)
	if c.Ledger.MaxMB <= 0 {
		c.Ledger.MaxMB = DefaultLedgerMaxMB
	}
	if c.Ledger.MaxDays <= 0 {
		c.Ledger.MaxDays = DefaultLedgerMaxDays
	}
	c.Ledger.MaxMB = min(c.Ledger.MaxMB, maxLedgerMB)
	c.Ledger.MaxDays = min(c.Ledger.MaxDays, maxLedgerDays)
}

func (c *Config) validateCollection() error {
	seen := map[string]bool{}
	for _, channel := range c.Collection.Channels {
		if !slices.Contains(boundary.Channels, channel) {
			return fmt.Errorf("collection.channels: unknown channel %q (use %s, or none)", channel, strings.Join(boundary.Channels, ", "))
		}
		if seen[channel] {
			return fmt.Errorf("collection.channels: channel %q is listed twice", channel)
		}
		seen[channel] = true
	}
	if c.Ledger.Required && !flagOn(c.Ledger.Enabled) {
		return errors.New("ledger.required needs ledger.enabled: a disabled ledger cannot hold sends")
	}
	return nil
}

func (c *Config) CollectionChannels() []string {
	if c == nil {
		return slices.Clone(boundary.Channels)
	}
	channels := make([]string, 0, len(c.Collection.Channels))
	for _, channel := range boundary.Channels {
		if !slices.Contains(c.Collection.Channels, channel) || (channel == boundary.ChannelIPP && !c.IPPEnabled()) {
			continue
		}
		channels = append(channels, channel)
	}
	return channels
}

func flagOn(flag *bool) bool { return flag == nil || *flag }

func (c *Config) EnterpriseSubtree() bool {
	return c == nil || flagOn(c.Collection.EnterpriseSubtree)
}

func (c *Config) ClearLabels() bool { return c == nil || flagOn(c.Collection.Labels) }

func (c *Config) SurveyAllowed() bool { return c == nil || flagOn(c.Collection.Survey) }

func (c *Config) ReportPrinterAddress() bool {
	return c == nil || flagOn(c.Collection.ReportPrinterAddress)
}

func (c *Config) MaxSNMPRequestsPerSecond() int {
	ceiling := boundary.V1.Budgets.Survey.RequestsPerSecond
	if c == nil {
		return ceiling
	}
	return boundary.RequestsPerSecond(ceiling, c.Collection.MaxSNMPRequestsPerSecond)
}

func (c *Config) LedgerEnabled() bool {
	return c != nil && c.DataDir != "" && flagOn(c.Ledger.Enabled)
}

func (c *Config) LedgerDir() string { return filepath.Join(c.DataDir, LedgerDirName) }
