package snmp

import (
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func alertOID(col, idx string) string { return prtAlertEntry + "." + col + "." + idx }

func TestCollectAlerts(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		prtAlertEntry: {
			IntPDU(alertOID("2", "1"), 3),
			IntPDU(alertOID("3", "1"), 4),
			IntPDU(alertOID("4", "1"), 11),
			IntPDU(alertOID("7", "1"), 1102),
			StrPDU(alertOID("8", "1"), "SC542-00 Fusing thermistor error"),
			IntPDU(alertOID("2", "2"), 4),
			IntPDU(alertOID("7", "2"), 801),
			StrPDU(alertOID("8", "2"), "Tray 1 is low on paper"),
		},
	}}
	alerts, complete, err := CollectAlerts(sess)
	if err != nil {
		t.Fatalf("CollectAlerts: %v", err)
	}
	if !complete {
		t.Fatal("complete = false, want true")
	}
	want := []Alert{
		{Index: "1", Severity: 3, Training: 4, Group: 11, Code: 1102, Description: "SC542-00 Fusing thermistor error"},
		{Index: "2", Severity: 4, Code: 801, Description: "Tray 1 is low on paper"},
	}
	if !reflect.DeepEqual(alerts, want) {
		t.Fatalf("alerts = %+v, want %+v", alerts, want)
	}
}

func TestCollectAlertsEmptyTable(t *testing.T) {
	alerts, complete, err := CollectAlerts(&fakeSession{walks: map[string][]PDU{}})
	if err != nil || alerts != nil || !complete {
		t.Fatalf("empty table: got (%v, complete=%v, %v), want (nil, true, nil)", alerts, complete, err)
	}
}

func TestCollectAlertsRejectsAmbiguousWalk(t *testing.T) {
	for name, pdus := range map[string][]PDU{
		"duplicate binding": {
			IntPDU(alertOID("2", "1"), 3), IntPDU(alertOID("2", "1"), 4),
		},
		"out of subtree": {
			IntPDU("1.3.6.1.2.1.43.99.1", 3),
		},
	} {
		t.Run(name, func(t *testing.T) {
			sess := &fakeSession{walks: map[string][]PDU{prtAlertEntry: pdus}}
			alerts, complete, err := CollectAlerts(sess)
			if err == nil || complete || len(alerts) != 0 {
				t.Fatalf("ambiguous walk = alerts:%+v complete:%v err:%v", alerts, complete, err)
			}
		})
	}
}

func TestCollectAlertsCapsRowsAndText(t *testing.T) {
	var pdus []PDU
	for i := 0; i < maxAlertRows+10; i++ {
		pdus = append(pdus, IntPDU(alertOID("2", strconv.Itoa(i+1)), 4))
	}
	criticalIdx := strconv.Itoa(maxAlertRows + 11)
	pdus = append(pdus, IntPDU(alertOID("2", criticalIdx), 3))
	pdus = append(pdus, StrPDU(alertOID("8", criticalIdx), "SC542 fuser"))
	long := strings.Repeat("x", maxAlertDescriptionLen+50)
	pdus = append(pdus, StrPDU(alertOID("8", "1"), "line1\r\nline2\x00"+long))

	alerts, complete := collectAlerts(pdus)
	if len(alerts) != maxAlertRows {
		t.Fatalf("row cap: got %d rows, want %d", len(alerts), maxAlertRows)
	}
	if complete {
		t.Fatal("truncated alert table reported complete")
	}
	if alerts[0].Severity != 3 || alerts[0].Description != "SC542 fuser" {
		t.Fatalf("critical row lost to the cap: first=%+v", alerts[0])
	}
	for _, a := range alerts {
		if len(a.Description) > maxAlertDescriptionLen {
			t.Fatalf("description not clamped: %d bytes", len(a.Description))
		}
		if strings.ContainsAny(a.Description, "\r\n\x00") {
			t.Fatalf("control characters not stripped: %q", a.Description)
		}
	}
}

func TestCollectAlertsQuarantinesMalformedFieldsWithoutLosingValidRows(t *testing.T) {
	oversizedIndex := strings.Repeat("1.", maxAlertIndexLen/2) + "1"
	pdus := []PDU{
		IntPDU(alertOID("2", "1"), 3),
		IntPDU(alertOID("3", "1"), 5),
		StrPDU(alertOID("8", "1"), "SC542 fuser failure"),
		IntPDU(alertOID("2", "2"), int64(math.MaxInt32)+1),
		StrPDU(alertOID("8", "2"), "C6000 call service"),
		StrPDU(alertOID("7", "3"), "not-an-integer"),
		StrPDU(alertOID("8", oversizedIndex), "hostile row"),
	}

	alerts, complete := collectAlerts(pdus)

	if complete {
		t.Fatal("malformed alert table reported complete")
	}
	want := []Alert{
		{Index: "1", Severity: 3, Training: 5, Description: "SC542 fuser failure"},
		{Index: "2", Description: "C6000 call service"},
	}
	if !reflect.DeepEqual(alerts, want) {
		t.Fatalf("alerts = %+v, want safe partial evidence %+v", alerts, want)
	}
}

func TestCollectAlertsMalformedOnlyRowCannotProveCleanSnapshot(t *testing.T) {
	alerts, complete := collectAlerts([]PDU{IntPDU(alertOID("2", "7"), -1)})

	if complete || len(alerts) != 0 {
		t.Fatalf("malformed-only table = %+v, complete=%t; want empty partial evidence", alerts, complete)
	}
}

func TestCollectConsoleText(t *testing.T) {
	sess := &fakeSession{walks: map[string][]PDU{
		OIDPrtConsoleDisplayText: {
			StrPDU(OIDPrtConsoleDisplayText+".1.1", "50.22.01 Error"),
			StrPDU(OIDPrtConsoleDisplayText+".1.2", "To continue\r\nturn off then on"),
			StrPDU(OIDPrtConsoleDisplayText+".1.3", ""),
		},
	}}
	text, err := CollectConsoleText(sess)
	if err != nil {
		t.Fatalf("CollectConsoleText: %v", err)
	}
	if text != "50.22.01 Error / To continue turn off then on" {
		t.Fatalf("console text = %q", text)
	}
}

func TestCollectStatusCarriesAlerts(t *testing.T) {
	sess := kyoceraFixture()
	sess.walks[prtAlertEntry] = []PDU{
		IntPDU(alertOID("2", "1"), 3),
		IntPDU(alertOID("7", "1"), 503),
		StrPDU(alertOID("8", "1"), "C6000 Call service"),
	}
	st, err := CollectStatus(sess)
	if err != nil {
		t.Fatalf("CollectStatus: %v", err)
	}
	if !st.AlertsOK {
		t.Fatal("AlertsOK = false, want true")
	}
	if !st.AlertsAvailable || !st.ConsoleAvailable || !st.DetectedErrorStateAvailable {
		t.Fatalf("status capability evidence missing: %+v", st)
	}
	if len(st.Alerts) != 1 || st.Alerts[0].Code != 503 || st.Alerts[0].Description != "C6000 Call service" {
		t.Fatalf("alerts = %+v", st.Alerts)
	}
}

func TestCollectStatusRetainsIndependentAlertsWhenScalarGetFails(t *testing.T) {
	sess := &rawResponseSession{
		getErr: errors.New("host-resources scalar group unavailable"),
		walkPDUs: []PDU{
			IntPDU(alertOID("2", "1"), 3),
			IntPDU(alertOID("3", "1"), 5),
			IntPDU(alertOID("7", "1"), 1004),
			StrPDU(alertOID("8", "1"), "SC542 Fuser thermistor failure"),
		},
	}

	status, err := CollectStatus(sess)

	if err != nil {
		t.Fatalf("CollectStatus() error = %v, want independent alert evidence", err)
	}
	if status.PrinterStatus != "unknown" || !status.AlertsAvailable || !status.AlertsOK ||
		len(status.Alerts) != 1 || status.Alerts[0].Code != 1004 {
		t.Fatalf("CollectStatus() = %+v, want complete standalone alert snapshot", status)
	}
}
