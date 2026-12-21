package evidence

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
	"github.com/PrinterMS/printerms-agent/internal/proto"
	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

const (
	MaxPlanBytes    = 256 << 10
	maxPlanDepth    = 16
	planVersion     = 1
	SurveyAllow     = "allow"
	SurveySkip      = "skip"
	maxPlanFamilies = 4096
	maxPlanDevices  = 20000
	maxSelectors    = 256
)

var planIDPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ADR-0649 ADR-0736
var DailyWalks = mustOIDs(
	"1.3.6.1.2.1.43.10.2.1",
	"1.3.6.1.2.1.43.11.1.1",
	"1.3.6.1.2.1.43.16.5.1",
	"1.3.6.1.2.1.43.18.1.1",
)

// ADR-0649 ADR-0736
var DailyGets = []string{
	"1.3.6.1.2.1.1.1.0",
	"1.3.6.1.2.1.1.2.0",
	"1.3.6.1.2.1.1.3.0",
	"1.3.6.1.2.1.2.2.1.6.1",
	"1.3.6.1.2.1.25.3.5.1.1.1",
	"1.3.6.1.2.1.25.3.5.1.2.1",
	"1.3.6.1.2.1.43.5.1.1.17.1",
}

type Plan struct {
	ID       string
	Rejected int
	expires  time.Time
	cadence  int
	survey   bool
	channels []string
	families []family
	devices  map[string]int
}

type family struct {
	sysObjectID string
	model       string
	firmware    string
	selectors   []boundary.OID
	skips       []boundary.OID
	ipp         []string
	ippSet      bool
	survey      string
	cadence     int
}

type Target struct {
	Serial      string
	SysObjectID string
	Model       string
	Firmware    string
}

type Effective struct {
	PlanID   string
	Channels []string
	Survey   bool
	Cadence  time.Duration
	Walks    []boundary.OID
	Gets     []string
	Skips    []boundary.OID
	IPP      []string
}

// ADR-0649
func CompiledDefault() Plan {
	return Plan{cadence: boundary.V1.Budgets.Cadence.ReadFloorHours, survey: true, channels: slices.Clone(boundary.Channels)}
}

// ADR-0649 ADR-0736
func DecodePlan(raw []byte, now time.Time) (Plan, error) {
	var wire proto.EvidencePlan
	if err := strictjson.Decode(raw, &wire, MaxPlanBytes, maxPlanDepth); err != nil {
		return Plan{}, err
	}
	switch {
	case wire.Plan != planVersion:
		return Plan{}, fmt.Errorf("evidence plan version %d is not supported", wire.Plan)
	case !planIDPattern.MatchString(wire.ID):
		return Plan{}, errors.New("evidence plan id is invalid")
	case wire.ExpiresAt.IsZero() || !now.Before(wire.ExpiresAt):
		return Plan{}, errors.New("evidence plan has expired")
	case wire.Default.CadenceHours < 0 || (wire.Default.Survey != SurveyAllow && wire.Default.Survey != SurveySkip):
		return Plan{}, errors.New("evidence plan default is invalid")
	case len(wire.Families) > maxPlanFamilies || len(wire.Devices) > maxPlanDevices:
		return Plan{}, errors.New("evidence plan is too large")
	}
	plan := Plan{
		ID: wire.ID, expires: wire.ExpiresAt, survey: wire.Default.Survey == SurveyAllow, devices: map[string]int{},
	}
	plan.cadence = plan.slower(wire.Default.CadenceHours)
	for _, channel := range wire.Default.Channels {
		if !slices.Contains(boundary.Channels, channel) || slices.Contains(plan.channels, channel) {
			plan.Rejected++
			continue
		}
		plan.channels = append(plan.channels, channel)
	}
	for _, f := range wire.Families {
		decoded, rejected, err := decodeFamily(f)
		if err != nil {
			return Plan{}, err
		}
		plan.Rejected += rejected
		decoded.cadence = plan.slower(decoded.cadence)
		plan.families = append(plan.families, decoded)
	}
	for _, d := range wire.Devices {
		if d.Serial == "" || d.CadenceHours < 0 {
			return Plan{}, errors.New("evidence plan device entry is invalid")
		}
		if d.Resurvey {
			plan.Rejected++
		}
		plan.devices[d.Serial] = plan.slower(d.CadenceHours)
	}
	return plan, nil
}

func (p *Plan) slower(cadenceHours int) int {
	if cadenceHours > 0 && cadenceHours < boundary.V1.Budgets.Cadence.ReadFloorHours {
		p.Rejected++
		return 0
	}
	return cadenceHours
}

func decodeFamily(f proto.EvidencePlanFamily) (family, int, error) {
	sysObjectID, err := boundary.ParseOID(f.Match.SysObjectID)
	if err != nil || f.CadenceHours < 0 || (f.Survey != "" && f.Survey != SurveyAllow && f.Survey != SurveySkip) {
		return family{}, 0, errors.New("evidence plan family is invalid")
	}
	out := family{
		sysObjectID: sysObjectID.String(), model: strings.TrimSpace(f.Match.Model),
		firmware: strings.TrimSpace(f.Match.FirmwareToken), survey: f.Survey, cadence: f.CadenceHours,
	}
	rejected := 0
	if f.SNMP != nil {
		if len(f.SNMP.Walk)+len(f.SNMP.Skip) > maxSelectors {
			return family{}, 0, errors.New("evidence plan family has too many selectors")
		}
		for _, text := range f.SNMP.Walk {
			if oid, ok := selector(text); ok {
				out.selectors = append(out.selectors, oid)
			} else {
				rejected++
			}
		}
		for _, text := range f.SNMP.Skip {
			if oid, err := boundary.ParseOID(text); err == nil {
				out.skips = append(out.skips, oid)
			} else {
				rejected++
			}
		}
	}
	if f.IPP != nil {
		out.ippSet = true
		for _, name := range f.IPP.Attributes {
			if slices.Contains(defaultIPP, name) && !slices.Contains(out.ipp, name) {
				out.ipp = append(out.ipp, name)
			} else {
				rejected++
			}
		}
	}
	if f.Web != nil {
		rejected += len(f.Web.Entries)
	}
	return out, rejected, nil
}

func selector(text string) (boundary.OID, bool) {
	oid, err := boundary.ParseOID(text)
	if err != nil || len(oid) < 7 || boundary.V1.Judge(oid, nil) != boundary.Allowed {
		return nil, false
	}
	walks, gets := dailyRead([]boundary.OID{oid})
	return oid, len(walks)+len(gets) > 0
}

// ADR-0736
func dailyRead(selectors []boundary.OID) ([]boundary.OID, []string) {
	if len(selectors) == 0 {
		return slices.Clone(DailyWalks), slices.Clone(DailyGets)
	}
	var walks []boundary.OID
	for _, walk := range DailyWalks {
		if slices.ContainsFunc(selectors, walk.Under) {
			walks = append(walks, walk)
			continue
		}
		for _, s := range selectors {
			if s.Under(walk) {
				walks = append(walks, s)
			}
		}
	}
	var gets []string
	for _, get := range DailyGets {
		if slices.ContainsFunc(selectors, boundary.MustOID(get).Under) {
			gets = append(gets, get)
		}
	}
	return walks, gets
}

func (p Plan) Expired(now time.Time) bool { return p.ID != "" && !now.Before(p.expires) }

// ADR-0649 ADR-0736
func (p Plan) For(t Target, local []string, surveyAllowed bool) Effective {
	floor := time.Duration(boundary.V1.Budgets.Cadence.ReadFloorHours) * time.Hour
	effective := Effective{PlanID: p.ID, Survey: p.survey && surveyAllowed, Cadence: max(floor, hours(p.cadence))}
	for _, channel := range p.channels {
		if slices.Contains(local, channel) && channel != boundary.ChannelWeb {
			effective.Channels = append(effective.Channels, channel)
		}
	}
	effective.Walks, effective.Gets = dailyRead(nil)
	effective.IPP = slices.Clone(defaultIPP)
	if f, ok := p.match(t); ok {
		effective.Walks, effective.Gets = dailyRead(f.selectors)
		effective.Skips = f.skips
		if f.ippSet {
			effective.IPP = slices.Clone(f.ipp)
		}
		if f.survey == SurveySkip {
			effective.Survey = false
		}
		effective.Cadence = max(effective.Cadence, hours(f.cadence))
	}
	effective.Cadence = max(effective.Cadence, hours(p.devices[t.Serial]))
	return effective
}

var defaultIPP = []string{
	"printer-serial-number", "printer-make-and-model", "printer-firmware-string-version",
	"printer-impressions-completed", "printer-impressions-completed-col",
	"printer-media-sheets-completed", "printer-pages-completed", "color-supported",
	"marker-names", "marker-types", "marker-colors", "marker-levels", "printer-state", "printer-state-reasons",
}

func (p Plan) match(t Target) (family, bool) {
	best, bestScore := family{}, -1
	for _, f := range p.families {
		if f.sysObjectID != strings.TrimPrefix(t.SysObjectID, ".") {
			continue
		}
		score := 0
		if f.model != "" {
			if !strings.EqualFold(f.model, strings.TrimSpace(t.Model)) {
				continue
			}
			score++
		}
		if f.firmware != "" {
			if !strings.Contains(t.Firmware, f.firmware) {
				continue
			}
			score++
		}
		if score > bestScore {
			best, bestScore = f, score
		}
	}
	return best, bestScore >= 0
}

func hours(n int) time.Duration { return time.Duration(n) * time.Hour }

func mustOIDs(texts ...string) []boundary.OID {
	out := make([]boundary.OID, len(texts))
	for i, text := range texts {
		out[i] = boundary.MustOID(text)
	}
	return out
}
