package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	BumpMajor = "major"
	BumpMinor = "minor"
	BumpPatch = "patch"
)

const manifestLinePrefix = "Capability manifest: "

var disclosureLine = regexp.MustCompile(`^Disclosure impact:\s*(.*?)\s*$`)

func committed(root string) (Manifest, Dictionary, error) {
	manifest, dictionary, err := Build(root)
	if err != nil {
		return Manifest{}, Dictionary{}, err
	}
	for name, value := range map[string]any{ManifestFile: manifest, DictionaryFile: dictionary} {
		want, err := encode(value)
		if err != nil {
			return Manifest{}, Dictionary{}, err
		}
		got, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // the agent module being checked
		if err != nil {
			return Manifest{}, Dictionary{}, err
		}
		if !bytes.Equal(got, want) {
			return Manifest{}, Dictionary{}, fmt.Errorf("agent/%s is stale: it differs from what this code generates. "+
				"Run `go run ./cmd/printerms-agent-capabilities` in agent/ and commit the result", name)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(root, DigestFile)); !bytes.Equal(got, digestSource(manifest.Digest)) { //nolint:gosec // the agent module being checked
		return Manifest{}, Dictionary{}, fmt.Errorf("agent/%s does not carry the manifest digest; run `go run ./cmd/printerms-agent-capabilities` in agent/", DigestFile)
	}
	return manifest, dictionary, nil
}

func loadPrevious(dir string) (Manifest, Dictionary, error) {
	manifest, dictionary, err := load(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return Manifest{}, Dictionary{}, nil
	}
	return manifest, dictionary, err
}

// ADR-0655
func ReleaseProblems(changes []Change, bump string, changelog *string, digest string) []string {
	var problems []string
	widened := slices.ContainsFunc(changes, func(c Change) bool { return c.Kind == Widened })
	if widened && bump == BumpPatch {
		problems = append(problems, "the release widens a capability, so it must be a MINOR or MAJOR release, not a PATCH")
	}
	if changelog == nil {
		return problems
	}
	want := manifestLinePrefix + digest
	var manifestLines []string
	disclosure := ""
	scanner := bufio.NewScanner(strings.NewReader(*changelog))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, manifestLinePrefix) {
			manifestLines = append(manifestLines, line)
		}
		if match := disclosureLine.FindStringSubmatch(line); match != nil {
			disclosure = match[1]
		}
	}
	for _, line := range manifestLines {
		if line != want {
			problems = append(problems, fmt.Sprintf("the changelog section says %q, but this release's manifest is %s", line, digest))
		}
	}
	if len(changes) > 0 && !slices.Contains(manifestLines, want) {
		problems = append(problems, fmt.Sprintf("the capability manifest changed since the previous release; "+
			"add the line %q to the changelog section after reviewing the diff above", want))
	}
	if widened && strings.EqualFold(strings.TrimSuffix(disclosure, "."), "none") {
		problems = append(problems, "the release widens a capability, so the changelog's \"Disclosure impact:\" line cannot be none")
	}
	return problems
}

func runReleaseCheck(root, previousDir, bump, changelogPath string, out io.Writer) error {
	if !slices.Contains([]string{BumpMajor, BumpMinor, BumpPatch}, bump) {
		return fmt.Errorf("-bump must be %s, %s or %s", BumpMajor, BumpMinor, BumpPatch)
	}
	manifest, dictionary, err := committed(root)
	if err != nil {
		return err
	}
	oldManifest, oldDictionary, err := loadPrevious(previousDir)
	if err != nil {
		return fmt.Errorf("previous release manifest: %w", err)
	}
	if oldManifest.Digest == "" {
		if _, err := fmt.Fprintln(out, "the previous release has no capability manifest; every entry below is new"); err != nil {
			return err
		}
	}
	changes := Diff(oldManifest, oldDictionary, manifest, dictionary)
	if err := report(out, changes, oldManifest.Digest, manifest.Digest); err != nil {
		return err
	}
	var changelog *string
	if changelogPath != "" {
		raw, err := os.ReadFile(changelogPath) //nolint:gosec // the release check's own temporary file
		if err != nil {
			return err
		}
		section := string(raw)
		changelog = &section
	}
	if problems := ReleaseProblems(changes, bump, changelog, manifest.Digest); len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	return nil
}
