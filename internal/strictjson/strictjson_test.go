package strictjson_test

import (
	"strings"
	"testing"

	"github.com/PrinterMS/printerms-agent/internal/strictjson"
)

type document struct {
	Name string `json:"name"`
}

func TestDecodeAcceptsOneStrictDocument(t *testing.T) {
	var decoded document

	err := strictjson.Decode([]byte(`{"name":"printer"}`), &decoded, 1024, 8)

	if err != nil || decoded.Name != "printer" {
		t.Fatalf("Decode() = %+v, %v", decoded, err)
	}
}

func TestDecodeRejectsAmbiguousDocuments(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "duplicate key", raw: []byte(`{"name":"a","name":"b"}`), want: "duplicate object key"},
		{name: "case-folded duplicate key", raw: []byte(`{"name":"a","NAME":"b"}`), want: "duplicate object key"},
		{name: "Kelvin sign duplicate key", raw: []byte(`{"kind":"a","\u212aind":"b"}`), want: "duplicate object key"},
		{name: "unknown field", raw: []byte(`{"name":"a","secret":"b"}`), want: "unknown field"},
		{name: "trailing document", raw: []byte(`{"name":"a"}{"name":"b"}`), want: "trailing document"},
		{name: "invalid UTF-8", raw: []byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}'}, want: "valid UTF-8"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var decoded document

			err := strictjson.Decode(test.raw, &decoded, 1024, 8)

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Decode() error = %v, want %q", err, test.want)
			}
		})
	}
}
