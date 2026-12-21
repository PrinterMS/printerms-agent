package ipp

import (
	"context"
	"slices"
	"testing"

	goipp "github.com/OpenPrinting/goipp"
)

func TestEvidenceRequestAsksForTheIdentityAndTheCompiledNamesOnly(t *testing.T) {
	payload, err := encodeAttributesRequest("ipp://192.0.2.10:631/ipp/print", 9, []string{"printer-impressions-completed", "marker-names"})
	if err != nil {
		t.Fatal(err)
	}
	requested := requestedAttributes(t, payload)
	want := []string{"marker-names", "printer-device-id", "printer-impressions-completed", "printer-make-and-model", "printer-serial-number"}
	if !slices.Equal(requested, want) {
		t.Fatalf("requested = %v", requested)
	}
	collector := NewCollector(nil)
	if _, err := collector.QueryEvidenceTarget(context.Background(), Target{Host: "192.0.2.10"}, "", want); err == nil {
		t.Fatal("an evidence query needs the expected serial")
	}
	if _, err := collector.QueryEvidenceTarget(context.Background(), Target{Host: "192.0.2.10"}, "Z999ZZ00001", []string{"job-originating-user-name"}); err == nil {
		t.Fatal("a name outside the compiled list is never asked for")
	}
}

func TestEvidenceResponseNeedsTheSerialAndKeepsOnlyWhatWasAsked(t *testing.T) {
	var printer goipp.Attributes
	printer.Add(goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String("Z999ZZ00001")))
	printer.Add(goipp.MakeAttribute("printer-impressions-completed", goipp.TagInteger, goipp.Integer(123456)))
	printer.Add(goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(true)))
	printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
	printer.Add(goipp.MakeAttribute("marker-names", goipp.TagName, goipp.String("Black Toner")))
	printer.Add(goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("none")))
	printer.Add(goipp.MakeAttribute("printer-make-and-model", goipp.TagText, goipp.String("RICOH MP 501")))
	col := goipp.Collection{}
	col.Add(goipp.MakeAttribute("monochrome", goipp.TagInteger, goipp.Integer(100)))
	col.Add(goipp.MakeAttribute("note", goipp.TagDateTime, goipp.Integer(1)))
	printer.Add(goipp.MakeAttribute("printer-impressions-completed-col", goipp.TagBeginCollection, col))
	printer.Add(goipp.MakeAttribute("job-originating-user-name", goipp.TagName, goipp.String("Kovács Péter")))
	asked := []string{"printer-impressions-completed", "printer-impressions-completed-col", "color-supported", "printer-state",
		"marker-names", "printer-state-reasons", "printer-make-and-model", "marker-levels"}
	got, err := parseEvidence(printer, "Z999ZZ00001", asked)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, attribute := range got {
		names = append(names, attribute.Name)
	}
	if !slices.Equal(names, asked[:7]) || *got[0].Values[0].Int != 123456 || *got[2].Values[0].Int != 1 ||
		len(got[1].Values[0].Members) != 1 || !got[5].Values[0].Keyword || *got[6].Values[0].Text != "RICOH MP 501" {
		t.Fatalf("evidence = %+v", got)
	}
	if _, err := parseEvidence(printer, "Z999ZZ00002", asked); err == nil {
		t.Fatal("a printer with another serial must not answer evidence")
	}
}
