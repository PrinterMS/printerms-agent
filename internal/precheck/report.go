package precheck

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"strconv"
	"strings"

	"github.com/PrinterMS/printerms-agent/internal/displaylanguage"
)

const reportStyle = `<style>
:root { --fg:#111827; --muted:#4b5563; --line:#e5e7eb; --bg:#ffffff; --full:#15803d; --partial:#b45309; --missing:#b91c1c; }
@media (prefers-color-scheme: dark) { :root { --fg:#f3f4f6; --muted:#9ca3af; --line:#374151; --bg:#111827; --full:#4ade80; --partial:#fbbf24; --missing:#f87171; } }
body { margin:0; padding:24px 16px; background:var(--bg); color:var(--fg); font:15px/1.5 system-ui, sans-serif; }
main { max-width:1100px; margin:0 auto; }
h1 { font-size:22px; margin:0 0 4px; }
p { color:var(--muted); margin:4px 0 16px; }
.summary { display:flex; gap:24px; flex-wrap:wrap; margin:16px 0; }
.summary b { font-size:22px; display:block; }
.table { overflow-x:auto; }
table { width:100%; border-collapse:collapse; }
th, td { text-align:left; padding:8px; border-bottom:1px solid var(--line); vertical-align:top; }
th { font-size:13px; color:var(--muted); }
td small { color:var(--muted); display:block; }
.full { color:var(--full); font-weight:600; } .partial { color:var(--partial); font-weight:600; } .missing { color:var(--missing); font-weight:600; }
</style>`

// ADR-0106
func RenderHTML(report Report) []byte {
	report.Language, _ = displaylanguage.Parse(string(report.Language))
	messages := MessagesFor(report.Language)
	counts := map[string]int{}
	for _, printer := range report.Printers {
		counts[printer.Overall()]++
	}
	label := map[string]string{StateFull: messages.Full, StatePartial: messages.Partial, StateMissing: messages.Missing}
	esc := html.EscapeString
	var out strings.Builder
	write := func(parts ...string) {
		for _, part := range parts {
			out.WriteString(part)
		}
	}
	metric := func(m Metric) {
		write(`<td><span class="`, esc(m.State), `">`, esc(label[m.State]), `</span><small>`, esc(m.Detail), "</small></td>\n")
	}

	write("<!doctype html>\n<html lang=\"", esc(string(report.Language)), "\">\n<head>\n<meta charset=\"utf-8\">\n",
		"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>", esc(messages.Title), "</title>\n",
		reportStyle, "\n</head>\n<body>\n<main>\n<h1>", esc(messages.Title), "</h1>\n<p>", esc(report.Notice), "</p>\n")
	write("<p>", esc(messages.Generated), ": ", report.GeneratedAt.Format("2006-01-02 15:04"), " UTC · ",
		esc(messages.Agent), ": ", esc(report.AgentVersion), " · ", esc(messages.Ranges), ": ", esc(strings.Join(report.Ranges, ", ")),
		" · ", esc(messages.Probed), ": ", strconv.Itoa(report.Probed), "</p>\n")
	if report.TimedOut {
		write("<p>", esc(fmt.Sprintf(messages.TimedOut, report.Probed, report.Requested)), "</p>\n")
	}
	write("<div class=\"summary\">\n<div><b>", strconv.Itoa(len(report.Printers)), "</b>", esc(messages.Answered), "</div>\n")
	for _, state := range []struct{ state, text string }{{StateFull, messages.FullCount}, {StatePartial, messages.PartialCount}, {StateMissing, messages.MissingCount}} {
		write(`<div><b class="`, state.state, `">`, strconv.Itoa(counts[state.state]), "</b>", esc(state.text), "</div>\n")
	}
	write("</div>\n")
	if len(report.Printers) == 0 {
		write("<p>", esc(messages.Empty), "</p>\n")
	} else {
		write("<div class=\"table\"><table>\n<thead><tr>")
		for _, heading := range []string{messages.Address, messages.Model, messages.Counters, messages.Toner, messages.Errors, messages.Overall} {
			write("<th>", esc(heading), "</th>")
		}
		write("</tr></thead>\n<tbody>\n")
		for _, printer := range report.Printers {
			write("<tr>\n<td>", esc(printer.Address), "</td>\n<td>", esc(printer.Manufacturer), " ", esc(printer.Model))
			if printer.Firmware != "" {
				write("<small>", esc(printer.Firmware), "</small>")
			}
			write("</td>\n")
			metric(printer.Counters)
			metric(printer.Toner)
			metric(printer.Errors)
			overall := printer.Overall()
			write(`<td><span class="`, esc(overall), `">`, esc(label[overall]), "</span></td>\n</tr>\n")
		}
		write("</tbody>\n</table></div>\n")
	}
	write("<p>", esc(messages.Help), "</p>\n</main>\n</body>\n</html>\n")
	return []byte(out.String())
}

// ADR-0106
func WriteFiles(report Report, htmlPath string) (string, error) {
	page := RenderHTML(report)
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	jsonPath := strings.TrimSuffix(htmlPath, ".html") + ".json"
	if jsonPath == htmlPath {
		jsonPath = htmlPath + ".json"
	}
	for path, content := range map[string][]byte{htmlPath: page, jsonPath: append(data, '\n')} {
		if err := writeNew(path, content); err != nil {
			return "", err
		}
	}
	return jsonPath, nil
}

func writeNew(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-chosen output path
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
