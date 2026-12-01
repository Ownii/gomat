package gomat

import (
	"testing"
	"time"
)

func near(t *testing.T, got time.Duration, wantMs float64) {
	t.Helper()
	diff := got.Seconds()*1000 - wantMs
	if diff < -1 || diff > 1 {
		t.Errorf("got %v, want %.2fms", got, wantMs)
	}
}

func TestBackoffMatchesSpecTable21(t *testing.T) {
	var defaults MRPParams
	for n, want := range []float64{330, 330, 528, 844.8, 1351.68} {
		near(t, backoff(defaults, true, n, 0), want)
	}
	for n, want := range []float64{412.5, 412.5, 660, 1056, 1689.6} {
		near(t, backoff(defaults, true, n, 0.999999), want)
	}
}

func TestBackoffUsesIdleIntervalWhenPeerIdle(t *testing.T) {
	near(t, backoff(MRPParams{}, false, 0, 0), 550)
}

func TestBackoffUsesPeerTimings(t *testing.T) {
	near(t, backoff(MRPParams{IdleInterval: 15800 * time.Millisecond}, false, 0, 0), 17380)
}

func TestWithDefaultsFillsZeroes(t *testing.T) {
	got := MRPParams{}.withDefaults()
	if got.IdleInterval != 500*time.Millisecond || got.ActiveInterval != 300*time.Millisecond || got.ActiveThreshold != 4*time.Second {
		t.Fatalf("defaults %+v", got)
	}
	set := MRPParams{IdleInterval: time.Second, ActiveInterval: 2 * time.Second, ActiveThreshold: 3 * time.Second}
	if set.withDefaults() != set {
		t.Fatalf("set values changed: %+v", set.withDefaults())
	}
}

type step struct {
	counter uint32
	dup     bool
}

func runSteps(t *testing.T, encrypted bool, steps []step) {
	t.Helper()
	var w rxWindow
	for _, s := range steps {
		if got := w.accept(s.counter, encrypted); got != s.dup {
			t.Fatalf("counter %d: duplicate=%v, want %v", s.counter, got, s.dup)
		}
	}
}

func TestWindowEncrypted(t *testing.T) {
	runSteps(t, true, []step{
		{100, false},
		{100, true},
		{99, true}, // before the first counter of the session
		{103, false},
		{101, false},
		{101, true},
		{102, false},
		{103 - 33, true},
		{103 + 1<<31, false},
	})
}

func TestWindowUnencrypted(t *testing.T) {
	runSteps(t, false, []step{
		{100, false},
		{100, true},
		{50, false},
		{50, true},
		{100, false},
		{99, false},
		{99, true},
	})
}

func TestNewSessionStartsWithFreshWindow(t *testing.T) {
	var old, fresh rxWindow
	old.accept(100, true)
	if fresh.accept(100, true) {
		t.Fatal("a fresh window must accept a counter the old session saw")
	}
}

func TestSecureSessionAcceptsReorderedFirstMessages(t *testing.T) {
	m := newSecureMRPSession()
	if m.window.accept(5, true) || m.window.accept(4, true) {
		t.Fatal("a reordered first message of a secure session counted as duplicate")
	}
	if !m.window.accept(5, true) {
		t.Fatal("repeat of counter 5 not detected")
	}
}
