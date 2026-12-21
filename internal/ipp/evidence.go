package ipp

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/OpenPrinting/goipp"
)

// ADR-0648
var EvidenceAttributes = []string{
	"printer-serial-number", "printer-device-id", "printer-make-and-model",
	"printer-firmware-string-version", "printer-firmware-name", "printer-uuid",
	"printer-impressions-completed", "printer-impressions-completed-col",
	"printer-media-sheets-completed", "printer-media-sheets-completed-col",
	"printer-pages-completed", "printer-pages-completed-col",
	"color-supported", "pages-per-minute-color",
	"marker-colors", "marker-names", "marker-types", "marker-levels", "marker-high-levels", "marker-low-levels",
	"printer-state", "printer-state-reasons",
}

const maxCollectionDepth = 4

type EvidenceAttribute struct {
	Name   string
	Values []EvidenceValue
}

type EvidenceValue struct {
	Int     *int64
	Text    *string
	Keyword bool
	Members []EvidenceAttribute
}

type EvidenceQueryFunc func(context.Context, Target, string, []string) ([]EvidenceAttribute, error)

// ADR-0648
func (collector *Collector) QueryEvidenceTarget(ctx context.Context, target Target, expectedSerial string, names []string) ([]EvidenceAttribute, error) {
	if strings.TrimSpace(expectedSerial) == "" {
		return nil, errors.New("expected printer serial is required")
	}
	requested := make([]string, 0, len(names))
	for _, name := range names {
		if slices.Contains(EvidenceAttributes, name) && !slices.Contains(requested, name) {
			requested = append(requested, name)
		}
	}
	if len(requested) == 0 {
		return nil, errors.New("no IPP evidence attribute requested")
	}
	var out []EvidenceAttribute
	err := collector.exchange(ctx, target, func(ctx context.Context, client *http.Client, endpoint endpoint, path string) error {
		message, err := postEndpointPath(ctx, client, endpoint, target.Host, path, func(printerURI string, id uint32) ([]byte, error) {
			return encodeAttributesRequest(printerURI, id, requested)
		})
		if err != nil {
			return err
		}
		out, err = parseEvidence(message.Printer, expectedSerial, requested)
		return err
	})
	return out, err
}

func encodeAttributesRequest(printerURI string, id uint32, names []string) ([]byte, error) {
	requested := append([]string{"printer-serial-number", "printer-device-id", "printer-make-and-model"}, names...)
	slices.Sort(requested)
	return encodeGetPrinterAttributes(printerURI, id, slices.Compact(requested))
}

// ADR-0648
func parseEvidence(attributes goipp.Attributes, expectedSerial string, requested []string) ([]EvidenceAttribute, error) {
	byName, _, err := identifiedAttributes(attributes, expectedSerial)
	if err != nil {
		return nil, err
	}
	out := make([]EvidenceAttribute, 0, len(requested))
	for _, name := range requested {
		attribute, ok := byName[name]
		if !ok {
			continue
		}
		if converted := evidenceAttribute(name, attribute.Values, 0); len(converted.Values) > 0 {
			out = append(out, converted)
		}
	}
	return out, nil
}

func evidenceAttribute(name string, values goipp.Values, depth int) EvidenceAttribute {
	out := EvidenceAttribute{Name: strings.ToLower(name)}
	for _, value := range values {
		if converted, ok := evidenceValue(value.T, value.V, depth); ok {
			out.Values = append(out.Values, converted)
		}
	}
	return out
}

func evidenceValue(tag goipp.Tag, value goipp.Value, depth int) (EvidenceValue, bool) {
	switch v := value.(type) {
	case goipp.Integer:
		n := int64(v)
		return EvidenceValue{Int: &n}, tag == goipp.TagInteger || tag == goipp.TagEnum
	case goipp.Boolean:
		n := int64(0)
		if v {
			n = 1
		}
		return EvidenceValue{Int: &n}, true
	case goipp.String:
		text := string(v)
		switch tag {
		case goipp.TagText, goipp.TagName, goipp.TagURI:
			return EvidenceValue{Text: &text}, true
		case goipp.TagKeyword:
			return EvidenceValue{Text: &text, Keyword: true}, true
		}
	case goipp.TextWithLang:
		text := v.Text
		return EvidenceValue{Text: &text}, true
	case goipp.Collection:
		if depth >= maxCollectionDepth {
			return EvidenceValue{}, false
		}
		var members []EvidenceAttribute
		for _, member := range v {
			if converted := evidenceAttribute(member.Name, member.Values, depth+1); len(converted.Values) > 0 {
				members = append(members, converted)
			}
		}
		return EvidenceValue{Members: members}, len(members) > 0
	}
	return EvidenceValue{}, false
}
