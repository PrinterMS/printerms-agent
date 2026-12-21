package commanddelivery

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDeliverySurvivesRestartWithoutPrematureAcknowledgement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	delivery := Delivery{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"poll_counters", "poll_status"}}
	inbox := New(path)
	if err := inbox.Accept(delivery); err != nil {
		t.Fatal(err)
	}
	if inbox.Ack() != "" {
		t.Fatal("acknowledged before collection")
	}
	if err := inbox.Complete(delivery.ID, "poll_counters"); err != nil {
		t.Fatal(err)
	}
	inbox = New(path)
	if err := inbox.Accept(delivery); err != nil {
		t.Fatal(err)
	}
	id, pending, err := inbox.Pending()
	if err != nil || id != delivery.ID || !slices.Equal(pending, []string{"poll_status"}) {
		t.Fatalf("recovery: %s %v %v", id, pending, err)
	}
	if err := inbox.Complete(id, "poll_status"); err != nil {
		t.Fatal(err)
	}
	inbox = New(path)
	if err := inbox.Accept(delivery); err != nil {
		t.Fatal(err)
	}
	if inbox.Ack() != delivery.ID {
		t.Fatal("lost completed receipt")
	}
	_, pending, _ = inbox.Pending()
	if len(pending) != 0 {
		t.Fatalf("redelivery restarted completed work: %v", pending)
	}
}

func TestDeliveryWriteFailureCannotAcknowledgeOrForgetPendingWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commands.json")
	delivery := Delivery{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"sweep"}}
	inbox := New(path)
	if err := inbox.Accept(delivery); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := inbox.Complete(delivery.ID, "sweep"); err == nil {
		t.Fatal("completion write unexpectedly succeeded")
	}
	if inbox.Ack() != "" {
		t.Fatal("acknowledged an uncommitted completion")
	}
	_, pending, err := inbox.Pending()
	if err != nil || !slices.Equal(pending, []string{"sweep"}) {
		t.Fatalf("pending state lost: %v %v", pending, err)
	}
}

func TestDeliveryRejectsMutatedRetriesAndAllowsServerReassignment(t *testing.T) {
	inbox := New(filepath.Join(t.TempDir(), "commands.json"))
	delivery := Delivery{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"sweep"}}
	if err := inbox.Accept(delivery); err != nil {
		t.Fatal(err)
	}
	delivery.Commands[0] = "poll_status"
	if err := inbox.Accept(delivery); err == nil {
		t.Fatal("mutated retry accepted")
	}
	delivery.ID = "1123456789abcdef0123456789abcdef"
	if err := inbox.Accept(delivery); err != nil {
		t.Fatalf("server reassignment stranded inbox: %v", err)
	}
	if err := inbox.Complete("0123456789abcdef0123456789abcdef", "sweep"); err == nil {
		t.Fatal("old worker changed new delivery")
	}
	if inbox.Ack() != "" {
		t.Fatal("new delivery prematurely acknowledged")
	}
}

func TestInvalidOrCorruptDeliveryCannotExecuteOrAcknowledge(t *testing.T) {
	for _, delivery := range []Delivery{
		{ID: "bad", Commands: []string{"sweep"}},
		{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"shell"}},
		{ID: "0123456789abcdef0123456789abcdef", Commands: []string{"sweep", "sweep"}},
	} {
		if err := Validate(delivery); err == nil {
			t.Fatalf("accepted invalid delivery: %+v", delivery)
		}
	}
	path := filepath.Join(t.TempDir(), "commands.json")
	if err := os.WriteFile(path, []byte(`{"delivery":{"id":"0123456789abcdef0123456789abcdef","commands":["sweep"]},"pending":["shell"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	inbox := New(path)
	if inbox.Ack() != "" {
		t.Fatal("corrupt state acknowledged")
	}
	if _, _, err := inbox.Pending(); err == nil {
		t.Fatal("corrupt pending command accepted")
	}
}
