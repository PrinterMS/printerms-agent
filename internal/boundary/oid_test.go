package boundary

import (
	"strings"
	"testing"
)

func TestParseOIDAcceptsOnlyCanonicalNumericOIDs(t *testing.T) {
	for _, text := range []string{"1.3.6.1", ".1.3.6.1.2.1.1.2.0", "0.0", "1.3.6.1.4.1.4294967295"} {
		if _, err := ParseOID(text); err != nil {
			t.Errorf("ParseOID(%q) error = %v", text, err)
		}
	}
	tooLong := strings.Repeat("1.", maxOIDArcs) + "1"
	for _, text := range []string{"", ".", "1..3", "1.3.", "1.03", "1.a", "1.3.6.1.4.1.4294967296", "-1", tooLong} {
		if _, err := ParseOID(text); err == nil {
			t.Errorf("ParseOID(%q) accepted a malformed OID", text)
		}
	}
}

func TestOIDUnderComparesArcsNotStrings(t *testing.T) {
	cases := []struct {
		oid, root string
		want      bool
	}{
		{"1.3.6.1.4.1.2699.1.1.5", "1.3.6.1.4.1.2699.1.1", true},
		{"1.3.6.1.4.1.2699.1.10", "1.3.6.1.4.1.2699.1.1", false},
		{"1.3.6.1.4.1.110.1", "1.3.6.1.4.1.11", false},
		{"1.3.6.1.4.1.11", "1.3.6.1.4.1.11", true},
		{"1.3.6.1.4", "1.3.6.1.4.1", false},
	}
	for _, c := range cases {
		if got := MustOID(c.oid).Under(MustOID(c.root)); got != c.want {
			t.Errorf("%s Under %s = %v, want %v", c.oid, c.root, got, c.want)
		}
	}
}

func TestOIDTextRoundTrip(t *testing.T) {
	var oid OID
	if err := oid.UnmarshalText([]byte(".1.3.6.1.2.1.43")); err != nil {
		t.Fatal(err)
	}
	text, _ := oid.MarshalText()
	if string(text) != "1.3.6.1.2.1.43" || oid.Append(5, 1).String() != "1.3.6.1.2.1.43.5.1" {
		t.Fatalf("round trip = %s, append = %s", text, oid.Append(5, 1))
	}
	if err := oid.UnmarshalText([]byte("1..2")); err == nil {
		t.Fatal("UnmarshalText accepted a malformed OID")
	}
}
