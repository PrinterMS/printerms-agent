package snmp

import (
	"errors"
	"math"
	"strings"
	"unicode"
)

const (
	prtAlertEntry         = "1.3.6.1.2.1.43.18.1.1"
	ColAlertSeverityLevel = "1.3.6.1.2.1.43.18.1.1.2"
	ColAlertTrainingLevel = "1.3.6.1.2.1.43.18.1.1.3"
	ColAlertGroup         = "1.3.6.1.2.1.43.18.1.1.4"
	ColAlertCode          = "1.3.6.1.2.1.43.18.1.1.7"
	ColAlertDescription   = "1.3.6.1.2.1.43.18.1.1.8"
)

const OIDPrtConsoleDisplayText = "1.3.6.1.2.1.43.16.5.1.2"

const (
	maxAlertRows           = 16
	maxAlertIndexLen       = 128
	maxAlertDescriptionLen = 240
	maxConsoleLines        = 8
)

// ADR-0110
func CollectConsoleText(sess Session) (string, error) {
	pdus, err := strictWalk(sess, OIDPrtConsoleDisplayText)
	if err != nil {
		return "", err
	}
	lines := indexBySuffix(OIDPrtConsoleDisplayText, pdus)
	var parts []string
	for _, idx := range sortedSuffixes(lines) {
		if len(parts) >= maxConsoleLines {
			break
		}
		if line := sanitizeAlertText(lines[idx].String()); line != "" {
			parts = append(parts, line)
		}
	}
	joined := strings.Join(parts, " / ")
	if len(joined) > maxAlertDescriptionLen {
		joined = strings.ToValidUTF8(joined[:maxAlertDescriptionLen], "")
	}
	return joined, nil
}

type Alert struct {
	Index       string
	Severity    int32
	Training    int32
	Group       int32
	Code        int32
	Description string
}

// ADR-0110
func CollectAlerts(sess Session) ([]Alert, bool, error) {
	pdus, err := strictWalk(sess, prtAlertEntry)
	truncatedByTransport := errors.Is(err, ErrWalkLimit)
	if err != nil && !truncatedByTransport {
		return nil, false, err
	}
	alerts, complete := collectAlerts(pdus)
	complete = complete && !truncatedByTransport
	return alerts, complete, nil
}

// ADR-0110
func collectAlerts(pdus []PDU) ([]Alert, bool) {
	severity := indexBySuffix(ColAlertSeverityLevel, pdus)
	training := indexBySuffix(ColAlertTrainingLevel, pdus)
	group := indexBySuffix(ColAlertGroup, pdus)
	code := indexBySuffix(ColAlertCode, pdus)
	descriptions := indexBySuffix(ColAlertDescription, pdus)

	rows := map[string]PDU{}
	for _, column := range []map[string]PDU{severity, training, group, code, descriptions} {
		for idx := range column {
			rows[idx] = PDU{}
		}
	}

	complete := true
	var out []Alert
	for _, idx := range sortedSuffixes(rows) {
		if len(idx) > maxAlertIndexLen {
			complete = false
			continue
		}
		severityValue, severityOK := alertEnum(severity, idx)
		trainingValue, trainingOK := alertEnum(training, idx)
		groupValue, groupOK := alertEnum(group, idx)
		codeValue, codeOK := alertEnum(code, idx)
		description, descriptionOK := alertDescription(descriptions, idx)
		if !severityOK || !trainingOK || !groupOK || !codeOK || !descriptionOK {
			complete = false
		}
		a := Alert{
			Index:       idx,
			Severity:    severityValue,
			Training:    trainingValue,
			Group:       groupValue,
			Code:        codeValue,
			Description: description,
		}
		if a.Severity == 0 && a.Training == 0 && a.Group == 0 && a.Code == 0 && a.Description == "" {
			continue
		}
		out = append(out, a)
	}
	bounded, withinRowLimit := capAlerts(out)
	return bounded, complete && withinRowLimit
}

// ADR-0110
func alertEnum(column map[string]PDU, index string) (int32, bool) {
	pdu, present := column[index]
	if !present {
		return 0, true
	}
	if !pdu.IsInt || pdu.Int < 0 || pdu.Int > math.MaxInt32 {
		return 0, false
	}
	return int32(pdu.Int), true
}

func alertDescription(column map[string]PDU, index string) (string, bool) {
	pdu, present := column[index]
	if !present {
		return "", true
	}
	if pdu.IsInt {
		return "", false
	}
	return sanitizeAlertText(pdu.String()), true
}

// ADR-0110
func capAlerts(alerts []Alert) ([]Alert, bool) {
	if len(alerts) <= maxAlertRows {
		return alerts, true
	}
	keepFirst := func(a Alert) bool { return a.Severity == 3 || a.Training == 5 }
	out := make([]Alert, 0, maxAlertRows)
	for _, a := range alerts {
		if keepFirst(a) && len(out) < maxAlertRows {
			out = append(out, a)
		}
	}
	for _, a := range alerts {
		if !keepFirst(a) && len(out) < maxAlertRows {
			out = append(out, a)
		}
	}
	return out, false
}

// ADR-0110
func sanitizeAlertText(s string) string {
	s = decodeLegacyText(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxAlertDescriptionLen {
		s = strings.ToValidUTF8(s[:maxAlertDescriptionLen], "")
	}
	return s
}
