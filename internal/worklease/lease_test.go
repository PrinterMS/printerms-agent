package worklease

import (
	"context"
	"errors"
	"testing"
	"time"
)

func assignmentFor(t *testing.T, generation int64, host string) Assignment {
	t.Helper()
	bucket, err := AddressBucket(host)
	if err != nil {
		t.Fatal(err)
	}
	return Assignment{Protocol: Protocol, Generation: generation, Buckets: []int{bucket}, LeaseMilliseconds: MaxLease.Milliseconds()}
}

func TestLeaseConsumesTransportDelayAndStopsDisconnectedOwner(t *testing.T) {
	var gate Gate
	gate.Require()
	start := time.Now()
	if _, _, err := gate.Begin(context.Background(), "10.42.0.1", false, start); !errors.Is(err, ErrNoLease) {
		t.Fatal("restored managed agent ran without lease")
	}
	a := assignmentFor(t, 1, "10.42.0.1")
	if changed, err := gate.Apply(a, start, start.Add(30*time.Second)); err != nil || !changed {
		t.Fatalf("apply: %v %v", changed, err)
	}
	ctx, cancel, err := gate.Begin(context.Background(), "10.42.0.1", false, start.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.Equal(start.Add(MaxLease-clockMargin)) {
		t.Fatalf("response delay extended deadline: %v", deadline)
	}
	if _, _, err := gate.Begin(context.Background(), "10.42.0.1", false, deadline); !errors.Is(err, ErrNoLease) {
		t.Fatal("disconnected owner kept polling after expiry")
	}
	if _, err := gate.Apply(a, start, start.Add(MaxLease)); !errors.Is(err, ErrNoLease) {
		t.Fatal("late response revived old lease")
	}
}

func TestReassignmentCancelsOldWorkAndRejectsStaleResponses(t *testing.T) {
	var gate Gate
	now := time.Now()
	first := assignmentFor(t, 1, "10.42.0.1")
	if _, err := gate.Apply(first, now, now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel, err := gate.Begin(context.Background(), "10.42.0.1", false, now)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	next := Assignment{Protocol: Protocol, Generation: 2, Buckets: []int{}, LeaseMilliseconds: MaxLease.Milliseconds()}
	if _, err := gate.Apply(next, now.Add(time.Second), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("old in-flight work not cancelled")
	}
	if _, err := gate.Apply(first, now.Add(2*time.Second), now.Add(2*time.Second)); !errors.Is(err, ErrStale) {
		t.Fatal("old generation revived")
	}
	if _, _, err := gate.Begin(context.Background(), "10.42.0.1", false, now.Add(3*time.Second)); !errors.Is(err, ErrNoLease) {
		t.Fatal("standby started network work")
	}
	usb, done, err := gate.Begin(context.Background(), "127.0.0.1", true, now.Add(3*time.Second))
	if err != nil || usb == nil {
		t.Fatalf("local USB rejected on live standby lease: %v", err)
	}
	done()
}

func TestRenewalDoesNotInterruptWorkAndNewRequestCanRecoverExpiredClient(t *testing.T) {
	var gate Gate
	now := time.Now()
	a := assignmentFor(t, 1, "10.42.0.1")
	if _, err := gate.Apply(a, now, now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel, err := gate.Begin(context.Background(), "10.42.0.1", false, now)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if changed, err := gate.Apply(a, now.Add(time.Minute), now.Add(time.Minute)); err != nil || changed {
		t.Fatalf("renewal: %v %v", changed, err)
	}
	if ctx.Err() != nil {
		t.Fatal("renewal cancelled same-generation work")
	}
	if _, err := gate.Apply(a, now.Add(time.Second), now.Add(time.Minute)); !errors.Is(err, ErrStale) {
		t.Fatal("out-of-order response accepted")
	}
	if _, err := gate.Apply(a, now.Add(10*time.Minute), now.Add(10*time.Minute)); err != nil {
		t.Fatalf("fresh renewal could not recover: %v", err)
	}
}

func TestMalformedAssignmentClosesGate(t *testing.T) {
	for _, change := range []func(*Assignment){
		func(a *Assignment) { a.Protocol = 99 }, func(a *Assignment) { a.Generation = 0 },
		func(a *Assignment) { a.Buckets = []int{1, 1} }, func(a *Assignment) { a.Buckets = []int{-1} },
		func(a *Assignment) { a.Buckets = []int{256} }, func(a *Assignment) { a.LeaseMilliseconds = -1 },
		func(a *Assignment) { a.LeaseMilliseconds = MaxLease.Milliseconds() + 1 },
	} {
		var gate Gate
		now := time.Now()
		a := assignmentFor(t, 1, "10.42.0.1")
		change(&a)
		if _, err := gate.Apply(a, now, now); err == nil {
			t.Fatal("malformed assignment accepted")
		}
		if _, _, err := gate.Begin(context.Background(), "10.42.0.1", false, now); err == nil {
			t.Fatal("bad lease fell back to unmanaged collection")
		}
	}
}

func TestAddressOwnershipUsesCanonicalIPs(t *testing.T) {
	a, _ := AddressBucket("10.42.0.1")
	b, _ := AddressBucket("::ffff:10.42.0.1")
	if a != b {
		t.Fatal("mapped IPv4 got different owner")
	}
	a, _ = AddressBucket("fe80::1%eth0")
	b, _ = AddressBucket("fe80:0:0::1%en0")
	if a != b {
		t.Fatal("local interface naming changed owner")
	}
	for _, invalid := range []string{"printer.local", "", "0.0.0.0", "127.0.0.1", "224.0.0.1"} {
		if _, err := AddressBucket(invalid); err == nil {
			t.Fatalf("invalid shared host accepted: %s", invalid)
		}
	}
}

func TestHandshakeWaitsForUnleasedTransportsToReturn(t *testing.T) {
	var gate Gate
	ctx, done, err := gate.Begin(context.Background(), "10.42.0.1", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gate.Require()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("unleased transport was not cancelled")
	}
	if gate.UnleasedDrained() {
		t.Fatal("cancellation falsely reported all old sockets closed")
	}
	done()
	done()
	if !gate.UnleasedDrained() {
		t.Fatal("closed old transport still blocks handshake")
	}
	if _, _, err := gate.Begin(context.Background(), "10.42.0.1", false, time.Now()); err == nil {
		t.Fatal("new transport began during handshake")
	}
}

func TestContinuityDetectsExpiryGapWithinSameGeneration(t *testing.T) {
	var gate Gate
	now := time.Now()
	assignment := assignmentFor(t, 1, "10.42.0.1")
	if _, err := gate.Apply(assignment, now, now); err != nil {
		t.Fatal(err)
	}
	before := gate.Snapshot(now)
	renewal := now.Add(time.Minute)
	if _, err := gate.Apply(assignment, renewal, renewal); err != nil {
		t.Fatal(err)
	}
	if gate.Snapshot(renewal).Continuity != before.Continuity {
		t.Fatal("uninterrupted renewal cancelled collection")
	}
	afterExpiry := renewal.Add(MaxLease + time.Second)
	if _, err := gate.Apply(assignment, afterExpiry, afterExpiry); err != nil {
		t.Fatal(err)
	}
	after := gate.Snapshot(afterExpiry)
	if !after.Live || after.Generation != before.Generation || after.Continuity == before.Continuity {
		t.Fatalf("expiry gap hidden from collection: before=%+v after=%+v", before, after)
	}
}
