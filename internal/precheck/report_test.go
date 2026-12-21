package precheck

import (
	"strings"
	"testing"
	"time"
)

func TestRenderHTMLEscapesEveryPrinterField(t *testing.T) {
	report := Report{
		Language: "en", GeneratedAt: time.Date(2026, 11, 6, 9, 30, 0, 0, time.UTC), AgentVersion: `1.0"<x>`,
		Ranges: []string{"192.0.2.0/24", "<r>"}, Probed: 254, Notice: "n&n",
		Printers: []Printer{{
			Address: "192.0.2.9", Manufacturer: "M", Model: `"><img src=x>`, Firmware: "<fw>",
			Counters: Metric{State: StateFull, Detail: "<c>"}, Toner: Metric{State: StatePartial, Detail: "t"},
			Errors: Metric{State: `x" onclick="y`, Detail: "e"},
		}},
	}
	text := string(RenderHTML(report))
	for _, want := range []string{
		"2026-11-06 09:30 UTC", "1.0&#34;&lt;x&gt;", "192.0.2.0/24, &lt;r&gt;", ": 254</p>", "n&amp;n",
		"&#34;&gt;&lt;img src=x&gt;", "<small>&lt;fw&gt;</small>", "<small>&lt;c&gt;</small>",
		`class="x&#34; onclick=&#34;y"`, "<div><b>1</b>", `<b class="full">0</b>`, "<th>Address</th>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
	for _, banned := range []string{"<img", "<fw>", `onclick="y"`} {
		if strings.Contains(text, banned) {
			t.Fatalf("report leaked %q", banned)
		}
	}
}
