// ADR-0088
package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

const pendingProbation = `{"schema_version":1,"nonce":"0123456789abcdef0123456789abcdef","target_version":"1.4.0","manifest_sequence":42}`

func TestPendingTransactionIsFalseWithoutAnyUpdateState(t *testing.T) {
	if PendingTransaction(t.TempDir()) {
		t.Fatal("PendingTransaction = true for an empty data directory")
	}
}

func TestPendingTransactionIsFalseForAMissingDataDirectory(t *testing.T) {
	if PendingTransaction(filepath.Join(t.TempDir(), "does-not-exist")) {
		t.Fatal("PendingTransaction = true for a data directory that does not exist")
	}
}

func TestPendingTransactionIsTrueWhileProbationIsOutstanding(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, probationFileName), []byte(pendingProbation), 0o444); err != nil {
		t.Fatal(err)
	}
	if !PendingTransaction(directory) {
		t.Fatal("PendingTransaction = false with a probation record: the update is not committed yet")
	}
}

func TestPendingTransactionStaysTrueAfterTheHealthAcknowledgement(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, probationFileName), []byte(pendingProbation), 0o444); err != nil {
		t.Fatal(err)
	}
	if marked, err := MarkHealthy(directory, "1.4.0"); err != nil || !marked {
		t.Fatalf("MarkHealthy = %v, %v", marked, err)
	}
	if !PendingTransaction(directory) {
		t.Fatal("PendingTransaction = false after only the health acknowledgement; the helper has not committed")
	}
}

func TestPendingTransactionClearsOnceTheTransactionFinishes(t *testing.T) {
	directory := t.TempDir()
	probation := filepath.Join(directory, probationFileName)
	if err := os.WriteFile(probation, []byte(pendingProbation), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(probation); err != nil {
		t.Fatal(err)
	}
	if PendingTransaction(directory) {
		t.Fatal("PendingTransaction = true after the probation record was removed (commit or rollback)")
	}
}

func TestPendingTransactionIsTrueForAnEmptyDataDirectory(t *testing.T) {
	if !PendingTransaction("  ") {
		t.Fatal("PendingTransaction = false for an empty data directory")
	}
}
