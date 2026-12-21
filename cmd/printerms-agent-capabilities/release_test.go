package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const digest = "sha256:" + "ab12"

func section(lines ...string) *string {
	text := strings.Join(lines, "\n")
	return &text
}

func TestReleaseProblems(t *testing.T) {
	widened := []Change{{Widened, "endpoints", "+POST /api/v1/dca/new"}}
	narrowed := []Change{{Narrowed, "endpoints", "-POST /api/v1/dca/old"}}
	line := "Capability manifest: " + digest
	for name, test := range map[string]struct {
		changes   []Change
		bump      string
		changelog *string
		want      []string
	}{
		"unchanged patch needs no line":          {nil, BumpPatch, section("Disclosure impact: none"), nil},
		"widened patch candidate fails":          {widened, BumpPatch, nil, []string{"MINOR or MAJOR"}},
		"widened minor candidate passes":         {widened, BumpMinor, nil, nil},
		"narrowed patch without the line":        {narrowed, BumpPatch, section("Disclosure impact: none"), []string{`add the line "` + line + `"`}},
		"narrowed patch with the line passes":    {narrowed, BumpPatch, section("- Removed: x", "", line, "", "Disclosure impact: none"), nil},
		"widened minor with disclosure passes":   {widened, BumpMinor, section(line, "Disclosure impact: notice 1.26 names the new endpoint"), nil},
		"widened minor with disclosure none":     {widened, BumpMinor, section(line, "Disclosure impact: none."), []string{"cannot be none"}},
		"a stale manifest line fails":            {nil, BumpPatch, section("Capability manifest: sha256:old", "Disclosure impact: none"), []string{"sha256:old"}},
		"widened patch release fails everything": {widened, BumpPatch, section("Disclosure impact: none"), []string{"MINOR or MAJOR", "add the line", "cannot be none"}},
	} {
		t.Run(name, func(t *testing.T) {
			problems := ReleaseProblems(test.changes, test.bump, test.changelog, digest)
			if len(problems) != len(test.want) {
				t.Fatalf("problems = %q, want %d", problems, len(test.want))
			}
			for i, want := range test.want {
				if !strings.Contains(problems[i], want) {
					t.Errorf("problem %d = %q, want it to mention %q", i, problems[i], want)
				}
			}
		})
	}
}

func copyManifest(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{ManifestFile, DictionaryFile} {
		raw, err := os.ReadFile(filepath.Join("../..", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReleaseCheckAgainstThePreviousRelease(t *testing.T) {
	manifest, _, err := committed("../..")
	if err != nil {
		t.Fatal(err)
	}
	same := t.TempDir()
	copyManifest(t, same)
	var out bytes.Buffer
	if err := runReleaseCheck("../..", same, BumpPatch, "", &out); err != nil || !strings.HasPrefix(out.String(), "summary: 0 widened, 0 narrowed, 0 changed") {
		t.Fatalf("unchanged release: %v\n%s", err, out.String())
	}

	notes := filepath.Join(t.TempDir(), "section.md")
	if err := os.WriteFile(notes, []byte("- Added: x\n\nDisclosure impact: new data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = runReleaseCheck("../..", t.TempDir(), BumpMinor, notes, &out)
	if err == nil || !strings.Contains(err.Error(), "Capability manifest: "+manifest.Digest) {
		t.Fatalf("a first manifest without its changelog line must fail: %v", err)
	}
	if !strings.HasPrefix(out.String(), "the previous release has no capability manifest") || !strings.Contains(out.String(), "widened endpoints: +POST /api/v1/dca/telemetry") {
		t.Fatalf("the report must list the whole first manifest as new:\n%s", out.String())
	}
	if err := os.WriteFile(notes, []byte("Capability manifest: "+manifest.Digest+"\nDisclosure impact: new data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runReleaseCheck("../..", t.TempDir(), BumpMinor, notes, &out); err != nil {
		t.Fatalf("a first manifest with its changelog line: %v", err)
	}
	if err := runReleaseCheck("../..", t.TempDir(), BumpPatch, "", &out); err == nil || !strings.Contains(err.Error(), "MINOR or MAJOR") {
		t.Fatalf("a first manifest cannot ship as a patch: %v", err)
	}
	if err := runReleaseCheck("../..", same, "huge", "", &out); err == nil {
		t.Fatal("an unknown bump must fail")
	}
}

func TestReleaseCheckRefusesAStaleCommittedManifest(t *testing.T) {
	root := t.TempDir()
	copyManifest(t, root)
	var out bytes.Buffer
	err := runReleaseCheck(root, root, BumpPatch, "", &out)
	if err == nil || !strings.Contains(err.Error(), "is stale") {
		t.Fatalf("a manifest that differs from the generated one must fail: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a stale manifest must fail before any diff is printed:\n%s", out.String())
	}
}
