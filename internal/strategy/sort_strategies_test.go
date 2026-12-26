package strategy

import (
	"math"
	"testing"
	"time"
)

// orderedIDs returns the current strategy order as a slice of IDs.
func orderedIDs(m *Manager) []string {
	ids := make([]string, len(m.strategies))
	for i, s := range m.strategies {
		ids[i] = s.ID()
	}
	return ids
}

// setConfidence overrides the neutral confidence assigned at Register time so a
// test can pin an exact score = Priority() - Confidence*confidenceWeight.
func setConfidence(m *Manager, id string, conf float64) {
	m.results[id].Confidence = conf
}

func assertOrder(t *testing.T, m *Manager, want []string) {
	t.Helper()
	got := orderedIDs(m)
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order mismatch: got %v, want %v", got, want)
		}
	}
}

// TestSortStrategiesByPriority: with confidence pinned to 0, score == priority,
// so strategies sort ascending by priority (lower tried first) regardless of the
// order they were registered in.
func TestSortStrategiesByPriority(t *testing.T) {
	m := NewManager()
	m.Register(&mockStrategy{id: "high", priority: 20})
	m.Register(&mockStrategy{id: "low", priority: 5})
	m.Register(&mockStrategy{id: "mid", priority: 12})
	for _, id := range []string{"high", "low", "mid"} {
		setConfidence(m, id, 0)
	}

	m.sortStrategies()

	assertOrder(t, m, []string{"low", "mid", "high"})
}

// TestSortStrategiesConfidenceBonus: equal priority, but higher confidence lowers
// the score (Confidence*10 bonus subtracted), so the more-confident strategy wins
// the tie and sorts first.
func TestSortStrategiesConfidenceBonus(t *testing.T) {
	m := NewManager()
	m.Register(&mockStrategy{id: "cold", priority: 10}) // score 10 - 0*10 = 10
	m.Register(&mockStrategy{id: "warm", priority: 10}) // score 10 - 1*10 = 0
	setConfidence(m, "cold", 0.0)
	setConfidence(m, "warm", 1.0)

	m.sortStrategies()

	assertOrder(t, m, []string{"warm", "cold"})
}

// TestSortStrategiesStableOnEqualScore: the bubble sort swaps only on strict
// score1 > score2, so entries with identical scores keep their registration
// order (stable). Guards against a strict->non-strict comparison regression that
// would reorder equal-score strategies nondeterministically.
func TestSortStrategiesStableOnEqualScore(t *testing.T) {
	m := NewManager()
	ids := []string{"a", "b", "c", "d"}
	for _, id := range ids {
		m.Register(&mockStrategy{id: id, priority: 10})
		setConfidence(m, id, 0.5)
	}

	m.sortStrategies()

	assertOrder(t, m, ids)
}

// androidPenaltyCase brackets the QUIC strategy's effective score between two TCP
// anchors to pin the exact adaptive penalty applied at a given TCP-timeout count.
// QUIC base score is 4.9 (priority 5, confidence 0.01); the penalty shifts it to
// 4.9+penalty, which must land strictly between anchorLow and anchorHigh.
type androidPenaltyCase struct {
	name       string
	timeouts   int
	anchorLow  int // TCP priority just below quic effective score
	anchorHigh int // TCP priority just above quic effective score
}

// TestSortStrategiesAndroidPenalty verifies the adaptive UDP penalty at all three
// thresholds: 0 timeouts -> +10, 1 -> +5, 2+ -> 0. This is the branch behind the
// prod bug where QUIC sorted first on a -no-quic server because AndroidMode was
// not propagated. TCP anchors are never penalized (penalty applies to UDP only),
// so their scores stay at their priority and bracket the QUIC score.
func TestSortStrategiesAndroidPenalty(t *testing.T) {
	cases := []androidPenaltyCase{
		{name: "0 timeouts penalty 10", timeouts: 0, anchorLow: 14, anchorHigh: 15}, // 4.9+10 = 14.9
		{name: "1 timeout penalty 5", timeouts: 1, anchorLow: 9, anchorHigh: 10},    // 4.9+5  = 9.9
		{name: "2 timeouts penalty 0", timeouts: 2, anchorLow: 4, anchorHigh: 5},    // 4.9+0  = 4.9
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager()
			m.androidMode = true
			m.consecutiveTCPTimeouts = tc.timeouts

			m.Register(&mockStrategy{id: "quic_test", priority: 5})
			m.Register(&mockStrategy{id: "tcp_low", priority: tc.anchorLow})
			m.Register(&mockStrategy{id: "tcp_high", priority: tc.anchorHigh})
			setConfidence(m, "quic_test", 0.01) // score 5 - 0.1 = 4.9
			setConfidence(m, "tcp_low", 0)
			setConfidence(m, "tcp_high", 0)

			m.sortStrategies()

			assertOrder(t, m, []string{"tcp_low", "quic_test", "tcp_high"})
		})
	}
}

// TestSortStrategiesAndroidPenaltyClampsAtZero: with timeouts far past the
// threshold the reduction exceeds basePenalty, but the penalty is clamped to 0
// (never negative), so QUIC gets no bonus and simply sorts by its raw score.
func TestSortStrategiesAndroidPenaltyClampsAtZero(t *testing.T) {
	m := NewManager()
	m.androidMode = true
	m.consecutiveTCPTimeouts = 100 // reduction 500 >> basePenalty 10

	m.Register(&mockStrategy{id: "quic_test", priority: 5})
	m.Register(&mockStrategy{id: "tcp_low", priority: 4})
	m.Register(&mockStrategy{id: "tcp_high", priority: 6})
	setConfidence(m, "quic_test", 0.01) // score 4.9, penalty clamped to 0
	setConfidence(m, "tcp_low", 0)
	setConfidence(m, "tcp_high", 0)

	m.sortStrategies()

	assertOrder(t, m, []string{"tcp_low", "quic_test", "tcp_high"})
}

// TestSortStrategiesAndroidModeOffNoPenalty: the same QUIC strategy that gets
// pushed below both TCP anchors under androidMode+0 timeouts sorts strictly
// first when androidMode is off, confirming the penalty is gated on the flag.
func TestSortStrategiesAndroidModeOffNoPenalty(t *testing.T) {
	m := NewManager()
	m.androidMode = false
	m.consecutiveTCPTimeouts = 0

	m.Register(&mockStrategy{id: "quic_test", priority: 5})
	m.Register(&mockStrategy{id: "tcp_a", priority: 8})
	m.Register(&mockStrategy{id: "tcp_b", priority: 12})
	for _, id := range []string{"quic_test", "tcp_a", "tcp_b"} {
		setConfidence(m, id, 0)
	}

	m.sortStrategies()

	assertOrder(t, m, []string{"quic_test", "tcp_a", "tcp_b"})
}

// TestSortStrategiesSingleAndEmpty: bubble sort bounds must not panic or corrupt
// the slice for lists of length 1 or 0.
func TestSortStrategiesSingleAndEmpty(t *testing.T) {
	single := NewManager()
	single.Register(&mockStrategy{id: "only", priority: 7})
	single.sortStrategies()
	assertOrder(t, single, []string{"only"})

	empty := NewManager()
	empty.sortStrategies()
	if len(empty.strategies) != 0 {
		t.Fatalf("expected empty strategy list, got %v", orderedIDs(empty))
	}
}

// TestSortStrategiesLatencyBreaksTie: equal priority and confidence, the faster
// strategy goes first. Latency used to be measured and then ignored.
func TestSortStrategiesLatencyBreaksTie(t *testing.T) {
	m := NewManager()
	m.Register(&mockStrategy{id: "slow", priority: 10})
	m.Register(&mockStrategy{id: "fast", priority: 10})
	setConfidence(m, "slow", 0.5)
	setConfidence(m, "fast", 0.5)
	m.results["slow"].ConnectLatency = 800 * time.Millisecond
	m.results["fast"].ConnectLatency = 60 * time.Millisecond

	m.sortStrategies()

	assertOrder(t, m, []string{"fast", "slow"})
}

// TestSortStrategiesLatencyDoesNotJumpPriority: latency never moves a strategy
// past one with a better priority, even with a confidence gap that leaves the
// two less than the latency cap apart.
func TestSortStrategiesLatencyDoesNotJumpPriority(t *testing.T) {
	m := NewManager()
	m.Register(&mockStrategy{id: "next", priority: 6})
	m.Register(&mockStrategy{id: "first", priority: 5})
	setConfidence(m, "next", 0.95)
	setConfidence(m, "first", 0.6)
	m.results["first"].ConnectLatency = 10 * time.Second
	m.results["next"].ConnectLatency = 20 * time.Millisecond

	m.sortStrategies()

	assertOrder(t, m, []string{"first", "next"})
}

func TestLatencyPenalty(t *testing.T) {
	for _, tc := range []struct {
		avg  time.Duration
		want float64
	}{
		{0, 0},
		{100 * time.Millisecond, 0},
		{200 * time.Millisecond, 1.0 / 3},
		{time.Minute, maxLatencyPenalty},
	} {
		if got := latencyPenalty(tc.avg); math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("latencyPenalty(%v) = %v, want %v", tc.avg, got, tc.want)
		}
	}
}

// TestSlowFailureDoesNotReorderNeighbours: REALITY (5) after one failure and
// with 400 ms Connect latency stays ahead of a healthy HTTP Polling (6).
// Latency plus the confidence gap used to put polling first (4.44 vs 4.10).
func TestSlowFailureDoesNotReorderNeighbours(t *testing.T) {
	m := NewManager()
	m.Register(&mockStrategy{id: "polling", priority: 6})
	m.Register(&mockStrategy{id: "reality", priority: 5})
	setConfidence(m, "reality", 0.95)
	setConfidence(m, "polling", 0.95)
	m.results["reality"].ConnectLatency = 400 * time.Millisecond

	m.mu.Lock()
	m.updateConfidence("reality", false)
	m.sortStrategies()
	m.mu.Unlock()

	assertOrder(t, m, []string{"reality", "polling"})
}

// TestScansBeforeMatchesSortOrder: the upgrade check (ScansBefore) and the
// scan order must agree on every pair, latency and the Android penalty
// included.
func TestScansBeforeMatchesSortOrder(t *testing.T) {
	m := NewManager()
	m.androidMode = true
	strats := []*mockStrategy{
		{id: "reality", priority: 5},
		{id: "polling", priority: 6},
		{id: "stego", priority: 7},
		{id: "seqovl", priority: 7},
		{id: "quic", priority: 3},
	}
	for _, s := range strats {
		m.Register(s)
	}
	setConfidence(m, "reality", 0.6)
	setConfidence(m, "polling", 0.95)
	setConfidence(m, "stego", 0.5)
	setConfidence(m, "seqovl", 0.5)
	m.results["reality"].ConnectLatency = 400 * time.Millisecond
	m.results["stego"].ConnectLatency = 900 * time.Millisecond
	m.results["seqovl"].ConnectLatency = 50 * time.Millisecond

	m.mu.Lock()
	m.sortStrategies()
	m.mu.Unlock()

	for i, a := range m.strategies {
		for _, b := range m.strategies[i+1:] {
			if !m.ScansBefore(a, b) || m.ScansBefore(b, a) {
				t.Fatalf("scan order %v disagrees with ScansBefore on %s, %s", orderedIDs(m), a.ID(), b.ID())
			}
		}
	}
	assertOrder(t, m, []string{"reality", "polling", "seqovl", "stego", "quic"})
}

// TestConnectLatencyIgnoresProbesAndResetsOnNetworkChange: probes do not feed
// the ranking latency, Connects do (EMA), and a network change clears it while
// ResetStrategyBlocks keeps it.
func TestConnectLatencyIgnoresProbesAndResetsOnNetworkChange(t *testing.T) {
	m := NewManager()
	m.Register(&mockStrategy{id: "a", priority: 5})

	m.mu.Lock()
	m.updateConfidenceStats("a", true, 5*time.Second)
	if got := m.results["a"].ConnectLatency; got != 0 {
		m.mu.Unlock()
		t.Fatalf("probe set ConnectLatency to %v", got)
	}
	m.updateConfidenceWithLatency("a", true, 200*time.Millisecond)
	m.updateConfidenceWithLatency("a", true, 100*time.Millisecond)
	got := m.results["a"].ConnectLatency
	m.mu.Unlock()
	if want := 170 * time.Millisecond; got != want {
		t.Fatalf("ConnectLatency %v, want %v", got, want)
	}

	m.ResetStrategyBlocks()
	if m.results["a"].ConnectLatency == 0 {
		t.Fatal("ResetStrategyBlocks cleared ConnectLatency")
	}
	m.ResetForNetworkChange()
	if got := m.results["a"].ConnectLatency; got != 0 {
		t.Fatalf("ConnectLatency %v after a network change, want 0", got)
	}
}

func TestLatencyCannotCrossInterleavedPriority(t *testing.T) {
	m := NewManager()
	for _, s := range []*mockStrategy{
		{id: "reality", priority: 5}, {id: "polling", priority: 6}, {id: "quic", priority: 5},
	} {
		m.Register(s)
	}
	setConfidence(m, "reality", 0.615)
	setConfidence(m, "polling", 0.95)
	setConfidence(m, "quic", 0.435)
	m.results["reality"].ConnectLatency = 400 * time.Millisecond
	m.sortStrategies()
	assertOrder(t, m, []string{"reality", "polling", "quic"})
}

func TestScanOrderTiesAreIdempotent(t *testing.T) {
	m := NewManager()
	m.androidMode = true
	m.consecutiveTCPTimeouts = 1
	for _, s := range []*mockStrategy{
		{id: "morph_a", priority: 10}, {id: "quic", priority: 5}, {id: "morph_b", priority: 10},
	} {
		m.Register(s)
	}
	setConfidence(m, "morph_a", 0.95)
	setConfidence(m, "quic", 0.75)
	setConfidence(m, "morph_b", 0.75)
	m.results["morph_a"].ConnectLatency = 400 * time.Millisecond
	m.sortStrategies()
	want := orderedIDs(m)
	for range 3 {
		m.sortStrategies()
		assertOrder(t, m, want)
	}
}

// TestSortStrategiesIndependentOfInputOrder: confidence and latency that make
// a pairwise "latency within a priority" comparison cyclic (seqovl < stego by
// latency, stego < websocket by score, websocket < seqovl by score) must still
// give one order whatever order the strategies were in before.
func TestSortStrategiesIndependentOfInputOrder(t *testing.T) {
	ids := []string{"stego", "seqovl", "websocket"}
	prio := map[string]int{"stego": 7, "seqovl": 7, "websocket": 8}
	perms := [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	want := []string{"stego", "websocket", "seqovl"}
	for _, p := range perms {
		m := NewManager()
		for _, i := range p {
			m.Register(&mockStrategy{id: ids[i], priority: prio[ids[i]]})
		}
		setConfidence(m, "stego", 0.75)
		setConfidence(m, "seqovl", 0.435)
		setConfidence(m, "websocket", 0.95)
		m.results["stego"].ConnectLatency = 900 * time.Millisecond
		m.results["seqovl"].ConnectLatency = 50 * time.Millisecond
		m.results["websocket"].ConnectLatency = 50 * time.Millisecond
		// Register sorts, so restore the exact permutation under test.
		m.strategies = nil
		for _, i := range p {
			m.strategies = append(m.strategies, m.results[ids[i]].Strategy)
		}
		m.sortStrategies()
		assertOrder(t, m, want)
		for i, a := range m.strategies {
			for _, b := range m.strategies[i+1:] {
				if !m.ScansBefore(a, b) || m.ScansBefore(b, a) {
					t.Fatalf("input %v: scan order %v disagrees on %s, %s", p, want, a.ID(), b.ID())
				}
			}
		}
		m.sortStrategies()
		assertOrder(t, m, want)
	}
}
