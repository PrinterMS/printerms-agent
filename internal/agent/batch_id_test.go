package agent

import "testing"

func TestBatchIDsAreStrictlyTimeOrdered(t *testing.T) {
	previous := randomID()
	for i := 0; i < 100; i++ {
		current := randomID()
		if current <= previous {
			t.Fatalf("batch ids are not increasing: %q then %q", previous, current)
		}
		previous = current
	}
}
