package knownprinters

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/PrinterMS/printerms-agent/internal/atomicfile"
	printeripp "github.com/PrinterMS/printerms-agent/internal/ipp"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	formatVersion = 1
	// ADR-0079
	maxStateBytes = 32 << 20
	maxHints      = 8192
	maxClockLead  = 5 * time.Minute
)

var earliestStateTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

type Target struct {
	Host            string `json:"host"`
	ResourcePath    string `json:"resource_path,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	Secure          bool   `json:"secure,omitempty"`
	Port            uint16 `json:"port,omitempty"`
	Transport       string `json:"transport,omitempty"`
	ConnectorSerial string `json:"connector_serial,omitempty"`
	ConnectorHWID   string `json:"connector_hwid,omitempty"`
}

// ADR-0079
type Hint struct {
	Serial         string       `json:"serial"`
	Manufacturer   string       `json:"manufacturer,omitempty"`
	Model          string       `json:"model,omitempty"`
	Host           string       `json:"host"`
	SNMPAvailable  bool         `json:"snmp_available,omitempty"`
	SNMPVersion    snmp.Version `json:"snmp_version,omitempty"`
	CommunityIndex int          `json:"community_index"`
	IdentitySource string       `json:"identity_source"`
	IPPTarget      Target       `json:"ipp_target"`
	SysObjectID    string       `json:"sys_object_id,omitempty"`
	SysDescr       string       `json:"sys_descr,omitempty"`
	Firmware       string       `json:"firmware,omitempty"`
	LastSeenAt     time.Time    `json:"last_seen_at"`
	LastCounterAt  time.Time    `json:"last_counter_at,omitempty"`
	LastSupplyAt   time.Time    `json:"last_supply_at,omitempty"`
	CounterPending bool         `json:"counter_pending,omitempty"`
	SupplyPending  bool         `json:"supply_pending,omitempty"`
}

type stateFile struct {
	Version int    `json:"version"`
	Hints   []Hint `json:"hints"`
}

type Store struct {
	path string
	now  func() time.Time
}

type SaveWarning struct {
	err     error
	omitted int
}

func (warning *SaveWarning) Error() string { return warning.err.Error() }
func (warning *SaveWarning) Unwrap() error { return warning.err }

func (warning *SaveWarning) Omitted() int { return warning.omitted }

func NewStore(path string) *Store {
	return &Store{path: path, now: time.Now}
}

func (store *Store) Load() ([]Hint, error) {
	raw, err := atomicfile.ReadBounded(store.path, maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var document stateFile
	if err := strictjson.Decode(raw, &document, maxStateBytes, 8); err != nil {
		return nil, fmt.Errorf("decode known-printer state: %w", err)
	}
	if document.Version != formatVersion {
		return nil, fmt.Errorf("unsupported known-printer state version %d", document.Version)
	}
	if len(document.Hints) > maxHints {
		return nil, fmt.Errorf("known-printer state contains %d hints, maximum is %d", len(document.Hints), maxHints)
	}
	hints, warnings := validHints(document.Hints, store.now().UTC(), "")
	return hints, errors.Join(warnings...)
}

func (store *Store) Save(hints []Hint) error {
	if len(hints) > maxHints {
		return fmt.Errorf("cannot persist %d known printers, maximum is %d", len(hints), maxHints)
	}
	validated, warnings := validHints(hints, store.now().UTC(), "persist ")
	if len(hints) > 0 && len(validated) == 0 {
		return errors.Join(warnings...)
	}
	raw, err := json.Marshal(stateFile{Version: formatVersion, Hints: validated})
	if err != nil {
		return fmt.Errorf("marshal known-printer state: %w", err)
	}
	if len(raw) > maxStateBytes {
		return fmt.Errorf("known-printer state exceeds %d bytes", maxStateBytes)
	}
	if err := atomicfile.WritePrivate(store.path, raw); err != nil {
		return fmt.Errorf("persist known-printer state: %w", err)
	}
	if warning := errors.Join(warnings...); warning != nil {
		return &SaveWarning{err: warning, omitted: len(hints) - len(validated)}
	}
	return nil
}

func validHints(hints []Hint, now time.Time, prefix string) ([]Hint, []error) {
	normalized := make([]Hint, 0, len(hints))
	counts := make(map[string]int, len(hints))
	var warnings []error
	for index := range hints {
		hint, warning, err := normalizeHint(hints[index], now)
		if err != nil {
			warnings = append(warnings, fmt.Errorf("%sknown-printer hint %d rejected: %w", prefix, index, err))
			continue
		}
		if warning != nil {
			warnings = append(warnings, fmt.Errorf("%sknown-printer hint %d repaired: %w", prefix, index, warning))
		}
		counts[identityKey(hint)]++
		normalized = append(normalized, hint)
	}
	valid := make([]Hint, 0, len(normalized))
	for _, hint := range normalized {
		if counts[identityKey(hint)] != 1 {
			warnings = append(warnings, fmt.Errorf("%sduplicate known-printer identity %q rejected", prefix, hint.Serial))
			continue
		}
		valid = append(valid, hint)
	}
	sortHints(valid)
	return valid, warnings
}

func normalizeHint(hint Hint, now time.Time) (Hint, error, error) {
	hint.Serial = strings.TrimSpace(hint.Serial)
	hint.Manufacturer = strings.TrimSpace(hint.Manufacturer)
	hint.Model = strings.TrimSpace(hint.Model)
	hint.SysObjectID = strings.TrimSpace(hint.SysObjectID)
	hint.SysDescr = strings.TrimSpace(hint.SysDescr)
	hint.Firmware = strings.TrimSpace(hint.Firmware)
	if hint.Serial == "" {
		return Hint{}, nil, errors.New("serial is required")
	}
	for _, field := range []struct {
		name  string
		value string
		max   int
	}{
		{"serial", hint.Serial, 256}, {"manufacturer", hint.Manufacturer, 128},
		{"model", hint.Model, 512}, {"sys_object_id", hint.SysObjectID, 256},
		{"sys_descr", hint.SysDescr, 1024}, {"firmware", hint.Firmware, 256},
	} {
		if len(field.value) > field.max || strings.ContainsFunc(field.value, unicode.IsControl) {
			return Hint{}, nil, fmt.Errorf("%s is invalid", field.name)
		}
	}
	address, err := netip.ParseAddr(strings.TrimSpace(hint.Host))
	localConnector := hint.IPPTarget.Transport == printeripp.TransportIPPUSB
	if err != nil || address.IsUnspecified() || address.IsMulticast() || (address.IsLoopback() && !localConnector) {
		return Hint{}, nil, errors.New("host must be a usable literal IP address")
	}
	hint.Host = address.Unmap().String()
	if hint.IdentitySource != "snmp" && hint.IdentitySource != "ipp" {
		return Hint{}, nil, errors.New("identity source is invalid")
	}
	if hint.IdentitySource == "snmp" && !hint.SNMPAvailable {
		return Hint{}, nil, errors.New("SNMP identity requires an available SNMP route")
	}
	if hint.SNMPAvailable {
		switch hint.SNMPVersion {
		case snmp.V1, snmp.V2c:
			if hint.CommunityIndex < 0 || hint.CommunityIndex >= maxHints {
				return Hint{}, nil, errors.New("SNMP community index is invalid")
			}
		case snmp.V3:
			if hint.CommunityIndex != -1 {
				return Hint{}, nil, errors.New("SNMPv3 hint must not select a community")
			}
		default:
			return Hint{}, nil, errors.New("SNMP version is invalid")
		}
	} else {
		hint.SNMPVersion = ""
		hint.CommunityIndex = -1
	}

	if hint.IPPTarget.Host != "" {
		var target printeripp.Target
		var targetErr error
		if hint.IPPTarget.Transport == printeripp.TransportIPPUSB {
			target, targetErr = printeripp.NewIPPUSBTarget(
				hint.IPPTarget.Host, int(hint.IPPTarget.Port), hint.IPPTarget.ResourcePath,
				hint.IPPTarget.ConnectorSerial, hint.IPPTarget.ConnectorHWID,
			)
		} else {
			target, targetErr = printeripp.NewTarget(
				hint.IPPTarget.Host, hint.IPPTarget.ResourcePath,
				hint.IPPTarget.ServerName, hint.IPPTarget.Secure,
			)
		}
		if targetErr != nil || target.Host != hint.Host {
			return Hint{}, nil, errors.New("IPP route is invalid or points at another host")
		}
		hint.IPPTarget = Target(target)
	} else if hint.IdentitySource == "ipp" {
		return Hint{}, nil, errors.New("IPP identity requires an IPP route")
	}

	if hint.LastSeenAt.IsZero() || hint.LastSeenAt.Before(earliestStateTime) {
		return Hint{}, nil, errors.New("last-seen timestamp is invalid")
	}
	var warnings []error
	if hint.LastSeenAt.After(now.Add(maxClockLead)) {
		hint.LastSeenAt = now
		warnings = append(warnings, errors.New("future last-seen timestamp clamped"))
	}
	hint.LastSeenAt = hint.LastSeenAt.UTC()
	hint.LastCounterAt = safePastTime(hint.LastCounterAt, now, "counter", &warnings)
	hint.LastSupplyAt = safePastTime(hint.LastSupplyAt, now, "supply", &warnings)
	return hint, errors.Join(warnings...), nil
}

func safePastTime(value, now time.Time, name string, warnings *[]error) time.Time {
	if value.IsZero() {
		return time.Time{}
	}
	if value.Before(earliestStateTime) || value.After(now.Add(maxClockLead)) {
		*warnings = append(*warnings, fmt.Errorf("invalid %s timestamp discarded", name))
		return time.Time{}
	}
	return value.UTC()
}

func identityKey(hint Hint) string {
	return strings.ToLower(hint.Manufacturer) + "\x00" + hint.Serial
}

func sortHints(hints []Hint) {
	slices.SortFunc(hints, func(a, b Hint) int {
		return cmp.Or(strings.Compare(identityKey(a), identityKey(b)), strings.Compare(a.Host, b.Host))
	})
}
