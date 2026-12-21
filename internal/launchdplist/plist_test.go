package launchdplist

import (
	"slices"
	"strings"
	"testing"
)

const collectorPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.printerms.agent</string>
  <key>UserName</key><string>_printerms</string>
  <key>GroupName</key><string>_printerms</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/printerms-agent</string>
    <string>--config</string>
    <string>/Library/Application Support/PrinterMS/Agent/agent.json</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PRINTERMS_LANGUAGE</key><string>hu</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>WatchPaths</key><array><string>/x</string></array>
  <!-- the agent's own logger owns agent.log -->
  <key>StandardErrorPath</key><string>/Library/Application Support/PrinterMS/Agent/Data/agent.stderr.log</string>
</dict>
</plist>
`

func TestParseReadsTheTrustedKeysAndSkipsTheRest(t *testing.T) {
	job, err := Parse([]byte(collectorPlist))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if job.Label != "com.printerms.agent" || job.UserName != "_printerms" || job.GroupName != "_printerms" {
		t.Fatalf("job = %+v", job)
	}
	want := []string{"/usr/local/bin/printerms-agent", "--config", "/Library/Application Support/PrinterMS/Agent/agent.json"}
	if !slices.Equal(job.ProgramArguments, want) {
		t.Fatalf("ProgramArguments = %q, want %q", job.ProgramArguments, want)
	}
	config, ok := job.ArgumentAfter("--config")
	if !ok || config != want[2] {
		t.Fatalf("ArgumentAfter(--config) = %q, %v", config, ok)
	}
}

func TestParseDecodesEntitiesAndKeepsMissingKeysEmpty(t *testing.T) {
	job, err := Parse([]byte(`<plist><dict><key>Label</key><string>a&amp;b</string></dict></plist>`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if job.Label != "a&b" || job.UserName != "" || job.ProgramArguments != nil {
		t.Fatalf("job = %+v", job)
	}
}

func TestParseRefusesAnythingButOneWellFormedDictionary(t *testing.T) {
	user := func(value string) string {
		return `<plist><dict><key>UserName</key>` + value + `</dict></plist>`
	}
	for name, body := range map[string]string{
		"empty":                      "",
		"truncated":                  `<plist><dict><key>UserName</key>`,
		"not a plist root":           `<dict><key>UserName</key><string>x</string></dict>`,
		"array root":                 `<plist><array/></plist>`,
		"two root values":            `<plist><dict></dict><dict></dict></plist>`,
		"content after the plist":    `<plist><dict></dict></plist><plist/>`,
		"text after the plist":       `<plist><dict></dict></plist>junk`,
		"repeated UserName":          `<plist><dict><key>UserName</key><string>a</string><key>UserName</key><string>root</string></dict></plist>`,
		"repeated nested key":        `<plist><dict><key>E</key><dict><key>A</key><string>1</string><key>A</key><string>2</string></dict></dict></plist>`,
		"UserName of the wrong type": user(`<integer>0</integer>`),
		"markup inside a string":     user(`<string>_print<b>erms</b></string>`),
		"value without a key":        `<plist><dict><string>x</string></dict></plist>`,
		"key without a value":        `<plist><dict><key>UserName</key></dict></plist>`,
		"text between keys":          `<plist><dict>junk<key>Label</key><string>x</string></dict></plist>`,
		"non-string argument":        `<plist><dict><key>ProgramArguments</key><array><integer>1</integer></array></dict></plist>`,
		"arguments not an array":     `<plist><dict><key>ProgramArguments</key><string>/bin/sh</string></dict></plist>`,
		"unknown value type":         `<plist><dict><key>X</key><object/></dict></plist>`,
		"undefined entity":           user(`<string>&evil;</string>`),
		"mismatched end tag":         user(`<string>x</key>`),
		"true with content":          `<plist><dict><key>RunAtLoad</key><true>yes</true></dict></plist>`,
		"namespaced root":            `<plist xmlns="urn:x"><dict></dict></plist>`,
		"oversized":                  `<plist><dict></dict></plist>` + strings.Repeat(" ", MaxBytes),
		"too deep": `<plist><dict><key>X</key>` + strings.Repeat("<array>", maxDepth+1) +
			strings.Repeat("</array>", maxDepth+1) + `</dict></plist>`,
	} {
		t.Run(name, func(t *testing.T) {
			if job, err := Parse([]byte(body)); err == nil {
				t.Fatalf("accepted %q as %+v", body, job)
			}
		})
	}
}

func TestArgumentAfterRequiresExactlyOneFlagWithAValue(t *testing.T) {
	for name, arguments := range map[string][]string{
		"missing":       {"/bin/agent"},
		"no value":      {"/bin/agent", "--config"},
		"given twice":   {"/bin/agent", "--config", "/a", "--config", "/b"},
		"empty program": nil,
	} {
		if value, ok := (Job{ProgramArguments: arguments}).ArgumentAfter("--config"); ok {
			t.Errorf("%s: ArgumentAfter = %q, true; want not found", name, value)
		}
	}
}
