package strategy

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSingleFlightGateSerializesAcrossDonorsDeterministically(t *testing.T) {
	g := newHandshakeGateWith(2, 0, 0)
	now := time.Unix(1_700_000_000, 0)
	g.clock = func() time.Time { return now }
	g.singleFlightMinSpacing = 450 * time.Millisecond
	g.singleFlightJitter = 0

	var waited []time.Duration
	g.waitFunc = func(_ context.Context, wait time.Duration) error {
		waited = append(waited, wait)
		return nil
	}

	first, err := g.acquireWithMode(context.Background(), "donor-one.example", true)
	if err != nil {
		t.Fatalf("acquire first donor: %v", err)
	}
	if got := len(g.global.slots); got != 1 {
		t.Fatalf("global slot occupancy = %d, want 1 while the first handshake is held", got)
	}
	if got, want := g.global.nextAllowed, now.Add(450*time.Millisecond); !got.Equal(want) {
		t.Fatalf("first global reservation = %v, want %v", got, want)
	}

	first()
	second, err := g.acquireWithMode(context.Background(), "donor-two.example", true)
	if err != nil {
		t.Fatalf("acquire second donor: %v", err)
	}
	if len(waited) != 1 || waited[0] != 450*time.Millisecond {
		t.Fatalf("cross-donor wait reservations = %v, want [450ms]", waited)
	}
	if got, want := g.global.nextAllowed, now.Add(900*time.Millisecond); !got.Equal(want) {
		t.Fatalf("second global reservation = %v, want %v", got, want)
	}
	second()
}

func TestSingleFlightRetainsSharedPerSNILimit(t *testing.T) {
	g := newHandshakeGateWith(2, 0, 0)
	now := time.Unix(1_700_000_000, 0)
	g.clock = func() time.Time { return now }
	g.singleFlightMinSpacing = 450 * time.Millisecond
	g.singleFlightJitter = 0

	// Prime the global lane so the next single-flight reservation has a
	// deterministic wait. The fake clock does not advance when waitFunc runs.
	prime, err := g.acquireWithMode(context.Background(), "other-donor.example", true)
	if err != nil {
		t.Fatalf("prime global single-flight lane: %v", err)
	}
	prime()

	first, err := g.acquire(context.Background(), "donor.example")
	if err != nil {
		t.Fatal(err)
	}
	second, err := g.acquire(context.Background(), "donor.example")
	if err != nil {
		first()
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	g.waitFunc = func(_ context.Context, wait time.Duration) error {
		if wait != 450*time.Millisecond {
			t.Fatalf("single-flight reservation wait = %v, want 450ms", wait)
		}
		cancel()
		return nil
	}
	if release, err := g.acquireWithMode(ctx, "donor.example", true); err == nil {
		release()
		first()
		second()
		t.Fatal("single-flight variant acquired a third shared per-SNI slot")
	}
	if got := len(g.global.slots); got != 0 {
		first()
		second()
		t.Fatalf("global lane occupancy after cancelled per-SNI acquisition = %d, want 0", got)
	}
	first()
	second()

	// Once the baseline handshakes release their shared slots, the variant can
	// acquire the same SNI and holds both the SNI and single-flight lanes.
	g.waitFunc = func(context.Context, time.Duration) error { return nil }
	variant, err := g.acquireWithMode(context.Background(), "donor.example", true)
	if err != nil {
		t.Fatalf("variant acquire after shared slots were released: %v", err)
	}
	if got := len(g.laneFor("donor.example").slots); got != 1 {
		t.Fatalf("shared per-SNI occupancy = %d, want 1", got)
	}
	if got := len(g.global.slots); got != 1 {
		t.Fatalf("single-flight occupancy = %d, want 1", got)
	}
	variant()
}

func TestSingleFlightIsExplicitOnlyAndSharesRealityGate(t *testing.T) {
	m := NewDefaultManager(DefaultManagerConfig{ServerAddr: "127.0.0.1:443", Secret: []byte("test-secret")})
	defer m.Close()
	var baseline *REALITYStrategy
	for _, s := range m.GetOrderedStrategies() {
		if s.ID() == "reality_singleflight" {
			t.Fatal("single-flight strategy appeared in automatic strategy order")
		}
		if s.ID() == "reality" {
			baseline = s.(*REALITYStrategy)
		}
	}
	variant, ok := m.explicitStrategies["reality_singleflight"].(*SingleFlightREALITYStrategy)
	if baseline == nil || !ok {
		t.Fatal("baseline REALITY or explicit-only variant was not registered")
	}
	if baseline.gate != variant.gate {
		t.Fatal("single-flight variant does not share the manager's REALITY gate")
	}
	if baseline.singleFlight || !variant.singleFlight {
		t.Fatal("single-flight lane mode changed on the wrong REALITY instance")
	}
	if !strings.Contains(m.ListStrategyIDs(), "reality_singleflight") {
		t.Fatal("explicit strategy ID is missing from the available strategy list")
	}

	if err := m.ForceStrategy("reality"); err != nil {
		t.Fatal(err)
	}
	selected := m.GetOrderedStrategies()
	if len(selected) != 1 || selected[0].ID() != "reality" {
		t.Fatalf("forcing baseline REALITY selected %v", singleFlightStrategyIDs(selected))
	}

	m2 := NewDefaultManager(DefaultManagerConfig{ServerAddr: "127.0.0.1:443", Secret: []byte("test-secret")})
	defer m2.Close()
	if err := m2.ForceStrategy("reality_singleflight"); err != nil {
		t.Fatal(err)
	}
	selected = m2.GetOrderedStrategies()
	if len(selected) != 1 || selected[0].ID() != "reality_singleflight" {
		t.Fatalf("explicitly forcing single-flight selected %v", singleFlightStrategyIDs(selected))
	}
}

func TestExplicitOnlyStrategiesAreExcludedFromProbeAll(t *testing.T) {
	m := NewManager()
	defer m.Close()
	regular := &singleFlightTestStrategy{id: "regular"}
	explicit := &singleFlightTestStrategy{id: "experimental"}
	m.Register(regular)
	m.registerExplicit(explicit)

	results := m.ProbeAll(context.Background(), "unused")
	if len(results) != 1 || results[0].Strategy.ID() != "regular" {
		t.Fatalf("ProbeAll results = %v, want only regular strategy", singleFlightStrategyIDsFromResults(results))
	}
	if regular.probeCalls != 1 || explicit.probeCalls != 0 {
		t.Fatalf("ProbeAll calls: regular=%d explicit=%d, want 1 and 0", regular.probeCalls, explicit.probeCalls)
	}
}

func TestExplicitOnlyStrategiesAreExcludedFromAutomaticFallback(t *testing.T) {
	m := NewManager()
	defer m.Close()
	regular := &singleFlightTestStrategy{id: "regular", connectErr: errors.New("regular failed")}
	explicit := &singleFlightTestStrategy{id: "experimental"}
	m.Register(regular)
	m.registerExplicit(explicit)

	_, _, err := m.ConnectExcluding(context.Background(), "unused", nil)
	if err == nil {
		t.Fatal("fallback unexpectedly succeeded")
	}
	if regular.connectCalls == 0 || explicit.connectCalls != 0 {
		t.Fatalf("fallback calls: regular=%d explicit=%d, want regular attempted and explicit-only untouched", regular.connectCalls, explicit.connectCalls)
	}
}

type singleFlightTestStrategy struct {
	id           string
	probeCalls   int
	connectCalls int
	connectErr   error
}

func (s *singleFlightTestStrategy) Name() string         { return s.id }
func (s *singleFlightTestStrategy) ID() string           { return s.id }
func (s *singleFlightTestStrategy) Priority() int        { return 1 }
func (s *singleFlightTestStrategy) Description() string  { return s.id }
func (s *singleFlightTestStrategy) RequiresServer() bool { return false }
func (s *singleFlightTestStrategy) Probe(context.Context, string) error {
	s.probeCalls++
	return nil
}
func (s *singleFlightTestStrategy) Connect(context.Context, string) (net.Conn, error) {
	s.connectCalls++
	if s.connectErr != nil {
		return nil, s.connectErr
	}
	return nil, errors.New("test strategy should not be dialed")
}

func singleFlightStrategyIDs(strategies []Strategy) []string {
	ids := make([]string, len(strategies))
	for i, s := range strategies {
		ids[i] = s.ID()
	}
	return ids
}

func singleFlightStrategyIDsFromResults(results []Result) []string {
	ids := make([]string, len(results))
	for i, r := range results {
		ids[i] = r.Strategy.ID()
	}
	return ids
}
