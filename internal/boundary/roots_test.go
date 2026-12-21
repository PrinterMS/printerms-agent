package boundary

import (
	"reflect"
	"slices"
	"testing"
)

func printerID(sys string, hr ...string) Identity {
	id := Identity{Printer: true}
	if sys != "" {
		id.SysObjectID = MustOID(sys)
	}
	for _, h := range hr {
		id.HrDeviceIDs = append(id.HrDeviceIDs, MustOID(h))
	}
	return id
}

func TestEnterpriseRootsComeOnlyFromTheDevicesOwnIdentity(t *testing.T) {
	cases := []struct {
		name    string
		id      Identity
		enabled bool
		want    []EnterpriseRoot
	}{
		{"sysObjectID PEN", printerID("1.3.6.1.4.1.367.1.1"), true, []EnterpriseRoot{{367, SourceSys}}},
		{"print server plus engine", printerID("1.3.6.1.4.1.11.2.3.9.1", "1.3.6.1.4.1.236.11.5.1"), true,
			[]EnterpriseRoot{{11, SourceSys}, {236, SourceHR}}},
		{"engine alias", printerID("1.3.6.1.4.1.674.10898.100.2.1.1"), true,
			[]EnterpriseRoot{{674, SourceSys}, {641, SourceAlias}}},
		{"generic platform PEN", printerID("1.3.6.1.4.1.8072.3.2.10"), true, nil},
		{"duplicate PEN", printerID("1.3.6.1.4.1.1347.41", "1.3.6.1.4.1.1347.43"), true, []EnterpriseRoot{{1347, SourceSys}}},
		{"at most three roots", printerID("1.3.6.1.4.1.674.1", "1.3.6.1.4.1.11.1", "1.3.6.1.4.1.236.1", "1.3.6.1.4.1.367.1"), true,
			[]EnterpriseRoot{{674, SourceSys}, {11, SourceHR}, {236, SourceHR}}},
		{"switch off", printerID("1.3.6.1.4.1.367.1.1"), false, nil},
		{"not a proven printer", Identity{SysObjectID: MustOID("1.3.6.1.4.1.367.1.1")}, true, nil},
		{"no enterprise sysObjectID", printerID("1.3.6.1.2.1.1"), true, nil},
	}
	for _, c := range cases {
		if got := V1.Enterprise(c.id, c.enabled); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Enterprise = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestJudgeDenyBeatsEveryAllow(t *testing.T) {
	ricoh := V1.Enterprise(printerID("1.3.6.1.4.1.367.1.1"), true)
	hp := V1.Enterprise(printerID("1.3.6.1.4.1.11.2.3.9.1"), true)
	cases := []struct {
		oid  string
		own  []EnterpriseRoot
		want Verdict
	}{
		{"1.3.6.1.2.1.43.10.2.1.4.1.1", nil, Allowed},
		{"1.3.6.1.2.1.1.1.0", nil, Allowed},
		{"1.3.6.1.4.1.2699.1.2.1.2.1.1.3.1", nil, Allowed},
		{"1.3.6.1.2.1.2.2.1.6.1", nil, Allowed},
		{"1.3.6.1.2.1.2.2.1.6.5", nil, Denied},
		{"1.3.6.1.2.1.2.2.1.2.1", nil, Denied},
		{"1.3.6.1.2.1.25.3.7.1.1", nil, Denied},
		{"1.3.6.1.2.1.25.3.8.1.2.1", nil, Denied},
		{"1.3.6.1.2.1.43.5.1.1.16.1", nil, Denied},
		{"1.3.6.1.2.1.43.14.1.1.9.1.1", nil, Denied},
		{"1.3.6.1.4.1.2699.1.1.1", nil, Denied},
		{"1.3.6.1.4.1.2699.1.2.1.2.1.1.7.1", nil, Denied},
		{"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.10.0", hp, Denied},
		{"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0", hp, Allowed},
		{"1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1", ricoh, Allowed},
		{"1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1", nil, Unproven},
		{"1.3.6.1.4.1.1602.1.11.1.3.1.4.101", ricoh, Unproven},
		{"1.3.6.1.4.1.8072.1.3.2", hp, Denied},
		{"1.3.6.1.2.1.99.1", nil, Outside},
		{"1.3.6.1.4.1", nil, Outside},
		{"1.3.6.1.6.3.15.1.2.2", nil, Denied},
	}
	for _, c := range cases {
		if got := V1.Judge(MustOID(c.oid), c.own); got != c.want {
			t.Errorf("Judge(%s) = %v, want %v", c.oid, got, c.want)
		}
	}
	if V1.Denied("1.3.x") || !V1.Denied("1.3.6.1.2.1.4.20.1.1") {
		t.Fatal("Denied must match deny roots and refuse to judge malformed text")
	}
}

func TestPolicyListsAreWellFormed(t *testing.T) {
	for _, deny := range V1.DenyRoots {
		for _, exact := range V1.ExactGets {
			if exact.Under(deny) && !deny.Equal(MustOID("1.3.6.1.2.1.2")) {
				t.Errorf("exact GET %s sits under deny root %s", exact, deny)
			}
		}
	}
	for _, list := range [][]OID{V1.IdentityOIDs, V1.BinaryOIDs, V1.CodeOIDs} {
		for _, oid := range list {
			if V1.Judge(oid, V1.Enterprise(printerID(oid.String()), true)) == Denied {
				t.Errorf("value-class OID %s sits under a deny root", oid)
			}
		}
	}
	for _, pen := range V1.GenericPENs {
		if V1.Enterprise(printerID(V1.EnterpriseRoot.Append(pen, 1).String()), true) != nil {
			t.Errorf("generic PEN %d became an own enterprise", pen)
		}
	}
	if len(V1.Channels) != 3 || V1.Version != Version {
		t.Fatalf("policy = version %d channels %v", V1.Version, V1.Channels)
	}
	for i, m := range V1.ManufacturerBranches {
		if i > 0 && V1.ManufacturerBranches[i-1].PEN >= m.PEN {
			t.Errorf("manufacturer %d is out of order or listed twice", m.PEN)
		}
		if slices.Contains(V1.GenericPENs, m.PEN) || len(m.Branches) == 0 {
			t.Errorf("manufacturer %d is generic or lists no branch", m.PEN)
		}
		tree := V1.EnterpriseRoot.Append(m.PEN)
		for _, branch := range m.Branches {
			if len(branch) <= len(tree) || !branch.Under(tree) {
				t.Errorf("manufacturer %d branch %s escapes its own tree", m.PEN, branch)
			}
			if _, denied := underAny(branch, V1.DenyRoots); denied {
				t.Errorf("manufacturer %d branch %s lies under a deny root", m.PEN, branch)
			}
		}
	}
}

func TestOnlyListedBranchesOfTheOwnManufacturerAreAllowed(t *testing.T) {
	own := V1.Enterprise(Identity{SysObjectID: MustOID("1.3.6.1.4.1.674.10898.100.2.1"), Printer: true}, true)
	cases := map[string]Verdict{
		"1.3.6.1.4.1.367.3.2.1.2.19.5.1.9.1":  Unproven,
		"1.3.6.1.4.1.641.2.1.2.1.6.1":         Allowed,
		"1.3.6.1.4.1.641.1.1.0":               Unlisted,
		"1.3.6.1.4.1.674.10898.100.2.1.2.1.6": Unlisted,
	}
	for text, want := range cases {
		if got := V1.Judge(MustOID(text), own); got != want {
			t.Errorf("Dell printer: Judge(%s) = %v, want %v", text, got, want)
		}
	}
	ricoh := V1.Enterprise(printerID("1.3.6.1.4.1.367.1.1"), true)
	for _, text := range []string{"1.3.6.1.4.1.367", "1.3.6.1.4.1.367.3.2.1", "1.3.6.1.4.1.367.3.2.1.6.1.1.4.0", "1.3.6.1.4.1.367.3.2.1.7.1"} {
		if got := V1.Judge(MustOID(text), ricoh); got != Unlisted {
			t.Errorf("Ricoh printer: Judge(%s) = %v, want unlisted", text, got)
		}
	}
	if got := V1.Branches(MustOID("1.3.6.1.4.1.674.1")); got != nil {
		t.Errorf("a manufacturer without a list has branches %v", got)
	}
}

func TestRequestsPerSecondOnlyLowersTheCeiling(t *testing.T) {
	for _, c := range [][3]int{{10, 0, 10}, {10, 3, 3}, {10, 50, 10}, {10, -1, 10}} {
		if got := RequestsPerSecond(c[0], c[1]); got != c[2] {
			t.Errorf("RequestsPerSecond(%d, %d) = %d, want %d", c[0], c[1], got, c[2])
		}
	}
}
