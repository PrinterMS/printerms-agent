package main

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"

	"github.com/PrinterMS/printerms-agent/internal/boundary"
)

const (
	Widened  = "widened"
	Narrowed = "narrowed"
	Changed  = "changed"
)

type Change struct {
	Kind string
	Area string
	Item string
}

func runDiff(oldDir, newDir string, out io.Writer) error {
	oldManifest, oldDictionary, err := load(oldDir)
	if err != nil {
		return fmt.Errorf("old: %w", err)
	}
	newManifest, newDictionary, err := load(newDir)
	if err != nil {
		return fmt.Errorf("new: %w", err)
	}
	return report(out, Diff(oldManifest, oldDictionary, newManifest, newDictionary), oldManifest.Digest, newManifest.Digest)
}

func report(out io.Writer, changes []Change, oldDigest, newDigest string) error {
	counts := map[string]int{}
	for _, change := range changes {
		counts[change.Kind]++
		if _, err := fmt.Fprintf(out, "%s %s: %s\n", change.Kind, change.Area, change.Item); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(out, "summary: %d widened, %d narrowed, %d changed (%s -> %s)\n",
		counts[Widened], counts[Narrowed], counts[Changed], oldDigest, newDigest)
	return err
}

// ADR-0647 ADR-0736
func Diff(oldManifest Manifest, oldDictionary Dictionary, newManifest Manifest, newDictionary Dictionary) []Change {
	var changes []Change
	sets := func(area string, allow bool, before, after any) {
		removed, added := setDelta(items(before), items(after))
		grow, shrink := Widened, Narrowed
		if !allow {
			grow, shrink = Narrowed, Widened
		}
		for _, item := range added {
			changes = append(changes, Change{grow, area, "+" + item})
		}
		for _, item := range removed {
			changes = append(changes, Change{shrink, area, "-" + item})
		}
	}
	ob, nb := oldManifest.Boundary, newManifest.Boundary
	sets("boundary.standard_roots", true, ob.StandardRoots, nb.StandardRoots)
	sets("boundary.exact_gets", true, ob.ExactGets, nb.ExactGets)
	sets("boundary.identity_oids", true, ob.IdentityOIDs, nb.IdentityOIDs)
	sets("boundary.binary_oids", true, ob.BinaryOIDs, nb.BinaryOIDs)
	sets("boundary.code_oids", true, ob.CodeOIDs, nb.CodeOIDs)
	sets("boundary.engine_aliases", true, ob.EngineAliases, nb.EngineAliases)
	if ob.ManufacturerBranches == nil && nb.ManufacturerBranches != nil {
		changes = append(changes, Change{Narrowed, "boundary.manufacturer_branches", "the whole own manufacturer tree -> listed branches only"})
	} else {
		sets("boundary.manufacturer_branches", true, manufacturerBranches(ob), manufacturerBranches(nb))
	}
	sets("boundary.snmp_operations", true, ob.SNMPOperations, nb.SNMPOperations)
	sets("boundary.ipp_operations", true, ob.IPPOperations, nb.IPPOperations)
	sets("boundary.printer_ports", true, ob.PrinterPorts, nb.PrinterPorts)
	sets("boundary.channels", true, ob.Channels, nb.Channels)
	sets("boundary.value_classes", true, ob.ValueClasses, nb.ValueClasses)
	sets("boundary.deny_roots", false, ob.DenyRoots, nb.DenyRoots)
	sets("boundary.redacted_oids", false, ob.RedactedOIDs, nb.RedactedOIDs)
	sets("boundary.denied_ports", false, ob.DeniedPorts, nb.DeniedPorts)
	sets("boundary.generic_pens", false, ob.GenericPENs, nb.GenericPENs)
	sets("code_oid_roots", true, oldManifest.CodeOIDRoots, newManifest.CodeOIDRoots)
	sets("endpoints", true, oldManifest.Endpoints, newManifest.Endpoints)
	sets("telemetry_kinds", true, oldManifest.TelemetryKinds, newManifest.TelemetryKinds)
	sets("outbound_fields", true, fieldNames(oldDictionary), fieldNames(newDictionary))
	if ob.MaxEnterpriseRoots != nb.MaxEnterpriseRoots {
		kind := Narrowed
		if nb.MaxEnterpriseRoots > ob.MaxEnterpriseRoots {
			kind = Widened
		}
		changes = append(changes, Change{kind, "boundary.max_enterprise_roots", fmt.Sprintf("%d -> %d", ob.MaxEnterpriseRoots, nb.MaxEnterpriseRoots)})
	}
	ov, nv := oldManifest.StringRules, newManifest.StringRules
	if ov.VocabularySHA256 != nv.VocabularySHA256 {
		kind := Changed
		switch {
		case nv.VocabularyWords > ov.VocabularyWords:
			kind = Widened
		case nv.VocabularyWords < ov.VocabularyWords:
			kind = Narrowed
		}
		changes = append(changes, Change{kind, "string_rules.vocabulary", fmt.Sprintf("%d -> %d words", ov.VocabularyWords, nv.VocabularyWords)})
	}
	ov.VocabularySHA256, nv.VocabularySHA256, ov.VocabularyWords, nv.VocabularyWords = "", "", 0, 0
	for _, pair := range []struct {
		area          string
		before, after any
	}{
		{"boundary.budgets", ob.Budgets, nb.Budgets},
		{"boundary.anchors", []boundary.OID{ob.EnterpriseRoot, ob.PrinterMIB, ob.HrDevicePrinter}, []boundary.OID{nb.EnterpriseRoot, nb.PrinterMIB, nb.HrDevicePrinter}},
		{"boundary.version", ob.Version, nb.Version},
		{"string_rules", ov, nv},
		{"local_switches", oldManifest.LocalSwitches, newManifest.LocalSwitches},
	} {
		if !reflect.DeepEqual(compact(pair.before), compact(pair.after)) {
			changes = append(changes, Change{Changed, pair.area, compact(pair.before) + " -> " + compact(pair.after)})
		}
	}
	return changes
}

func manufacturerBranches(policy boundary.Policy) []boundary.OID {
	var out []boundary.OID
	for _, m := range policy.ManufacturerBranches {
		out = append(out, m.Branches...)
	}
	return out
}

func fieldNames(dictionary Dictionary) []string {
	names := make([]string, 0, len(dictionary.Fields))
	for _, field := range dictionary.Fields {
		names = append(names, field.Endpoint+" "+field.Path+" "+field.Type)
	}
	return names
}

func compact(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(raw)
}

func items(value any) []string {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var elements []json.RawMessage
	if json.Unmarshal(raw, &elements) != nil {
		return nil
	}
	out := make([]string, 0, len(elements))
	for _, element := range elements {
		text := string(element)
		if unquoted, err := strconv.Unquote(text); err == nil {
			text = unquoted
		}
		out = append(out, text)
	}
	return out
}

func setDelta(before, after []string) (removed, added []string) {
	in := func(list []string) map[string]bool {
		set := make(map[string]bool, len(list))
		for _, item := range list {
			set[item] = true
		}
		return set
	}
	old, current := in(before), in(after)
	for item := range old {
		if !current[item] {
			removed = append(removed, item)
		}
	}
	for item := range current {
		if !old[item] {
			added = append(added, item)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)
	return removed, added
}
