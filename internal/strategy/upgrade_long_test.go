package strategy

import "testing"

func TestLiveUpgradePollingFallback(t *testing.T) {
	var m Manager
	poll, h2 := &HTTPPollingStrategy{}, &HTTP2StegoStrategy{}
	if m.PreferLiveUpgrade(poll, h2) || !m.PreferLiveUpgrade(h2, poll) {
		t.Fatal("live replacement must prefer HTTP/2 over polling")
	}
	m.results = map[string]*Result{poll.ID(): {Confidence: 1}, h2.ID(): {Confidence: 0.5}}
	if m.PreferLiveUpgrade(h2, poll) {
		t.Fatal("tied live scores should keep the healthy session")
	}
	if poll.Priority() >= h2.Priority() {
		t.Fatal("initial scan priority changed")
	}
}

func TestUpgradeBackoffLongFailureStreak(t *testing.T) {
	var m Manager
	id := upgradeKey{"reality", "192.0.2.1:443"}
	for i := range 1000 {
		m.recordUpgradeResultLocked(id, false)
		want := upgradeMaxSkip
		if i < 4 {
			want = [...]int{0, 1, 2, 4}[i]
		}
		if got := m.upgradeSkip[id]; got != want {
			t.Fatalf("after %d failures: skipped %d, want %d", i+1, got, want)
		}
	}
	other := upgradeKey{id.strategy, "[2001:db8::1]:443"}
	m.recordUpgradeResultLocked(other, true)
	if m.upgradeSkip[id] != upgradeMaxSkip || m.upgradeSkip[other] != 0 {
		t.Fatal("endpoint histories crossed")
	}
	m.recordUpgradeResultLocked(id, true)
	if m.upgradeSkip[id] != 0 || m.upgradeFails[id] != 0 {
		t.Fatal("confirmed upgrade did not reset backoff")
	}
}
