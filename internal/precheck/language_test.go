package precheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
	"github.com/PrinterMS/printerms-agent/internal/snmp"
)

func TestReportLanguageKeepsOriginalDeviceTextEscaped(t *testing.T) {
	for _, language := range displaylanguage.Supported() {
		messages := MessagesFor(language)
		printer := Printer{Address: "192.0.2.5", Manufacturer: "Gyártó <script>", Model: "Raw {{Title}}"}
		evaluate(kyoceraSession(), &printer, messages)
		report := Report{Language: language, GeneratedAt: time.Now(), Notice: messages.Notice, Printers: []Printer{printer}}
		page := RenderHTML(report)
		for _, want := range []string{`lang="` + string(language) + `"`, messages.Title, messages.CounterTotal, "Gyártó &lt;script&gt;", "Raw {{Title}}"} {
			if !strings.Contains(string(page), want) {
				t.Fatalf("%s report missing %q: %s", language, want, page)
			}
		}
		if language == "en" && strings.Contains(string(page), "támogatást kérhetsz") {
			t.Fatal("Hungarian support advice leaked")
		}
		data, err := json.Marshal(report)
		if err != nil || !strings.Contains(string(data), messages.CounterTotal) {
			t.Fatalf("JSON language differs: %s, %v", data, err)
		}
		if empty := RenderHTML(Report{Language: language, Notice: messages.Notice}); !strings.Contains(string(empty), messages.Empty) {
			t.Fatalf("empty report: %s", empty)
		}
	}
}

func TestHostErrorsUseSelectedLanguage(t *testing.T) {
	for _, language := range displaylanguage.Supported() {
		for _, targets := range []string{"", "not-an-address", "10.0.0.0/19"} {
			_, _, err := Hosts(targets, language)
			if err == nil {
				t.Fatal("invalid targets accepted")
			}
			if language == "en" && !strings.Contains(err.Error(), map[string]string{"": "Enter at least", "not-an-address": "Invalid or oversized", "10.0.0.0/19": "limited to 4096"}[targets]) {
				t.Fatal(err)
			}
		}
	}
}

type alertFailureSession struct {
	*fakeSession
	failure error
}

func (s alertFailureSession) Walk(root string) ([]snmp.PDU, error) {
	if root == "1.3.6.1.2.1.43.18.1.1" {
		return nil, s.failure
	}
	return s.fakeSession.Walk(root)
}

func TestLocalizedMetricDetailsCoverAvailablePartialAndMissingData(t *testing.T) {
	for _, language := range displaylanguage.Supported() {
		messages := MessagesFor(language)
		if got := evaluateCounters(kyoceraSession(), "Kyocera", messages); got.State != StateFull || got.Detail != messages.CounterBreakdown {
			t.Fatalf("breakdown: %+v", got)
		}
		if got := evaluateCounters(&fakeSession{}, "Acme", messages); got.Detail != messages.CounterMissing {
			t.Fatalf("missing counter: %+v", got)
		}
		for _, entry := range []struct {
			failure       error
			state, detail string
		}{
			{nil, StateFull, messages.AlertsFull}, {snmp.ErrWalkLimit, StatePartial, messages.AlertsPartial}, {errors.New("transport"), StateMissing, messages.AlertsMissing},
		} {
			got := evaluateErrors(alertFailureSession{&fakeSession{}, entry.failure}, messages)
			if got.State != entry.state || got.Detail != entry.detail {
				t.Fatalf("alerts: %+v", got)
			}
		}
		for _, levels := range [][]int64{{50, 30}, {50, -3}} {
			var rows []snmp.PDU
			for index, level := range levels {
				suffix := fmt.Sprintf(".1.%d", index+1)
				rows = append(rows, snmp.StrPDU(snmp.ColSuppliesDescription+suffix, []string{"Black Toner", "Cyan Toner"}[index]), snmp.IntPDU(snmp.ColSuppliesType+suffix, 3), snmp.IntPDU(snmp.ColSuppliesLevel+suffix, level), snmp.IntPDU(snmp.ColSuppliesMaxCapacity+suffix, 100), snmp.IntPDU(snmp.ColSuppliesSupplyUnit+suffix, 19))
			}
			session := &fakeSession{walks: map[string][]snmp.PDU{"1.3.6.1.2.1.43.11.1.1": rows}}
			got := evaluateToner(session, "Acme", messages)
			wantState, wantDetail := StateFull, fmt.Sprintf(messages.TonerFull, 2)
			if levels[1] < 0 {
				wantState, wantDetail = StatePartial, fmt.Sprintf(messages.TonerPartial, 2, 1)
			}
			if got.State != wantState || got.Detail != wantDetail {
				t.Fatalf("toner %s: %+v, want %s %s", language, got, wantState, wantDetail)
			}
		}
	}
}
