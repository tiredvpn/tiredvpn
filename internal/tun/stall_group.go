package tun

import (
	"fmt"
	"net/netip"
	"time"
)

func (f stalledFlow) evidence(alive bool, sent int) string {
	if f.group {
		return fmt.Sprintf("multiple networks stalled, keepalive echoed=%t sent=%d", alive, sent)
	}
	return fmt.Sprintf("keepalive echo 0/%d", sent)
}

// Track opens separately: one unanswered SYN must never trigger confirmation.
func (t *flowTable) trackOpen(key flowKey, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.syn == nil {
		t.syn = make(map[flowKey]time.Time)
	}
	since, exists := t.syn[key]
	if (exists && since.Before(t.lastTCP)) || (!exists && len(t.syn) < stallMaxFlows) {
		t.syn[key] = now
	}
}

// A server echo proves control liveness only. Require silence across distinct
// networks, not parallel requests to one host. Ignore pre-recovery evidence.
func (m *stallMonitor) widespread() time.Duration {
	return m.widespreadAt(m.now())
}

// Recheck at the original observation time so confirmation latency cannot
// age a group out. Replies and cancellations still invalidate the evidence.
func (m *stallMonitor) widespreadAt(now time.Time) time.Duration {
	t := m.flows
	t.mu.Lock()
	defer t.mu.Unlock()
	peers := make(map[netip.Prefix]bool)
	var oldest time.Duration
	add := func(k flowKey, since time.Time) {
		age := now.Sub(since)
		if since.IsZero() || since.Before(t.lastTCP) || age < m.threshold || age > 3*m.threshold {
			return
		}
		addr := k.remote.Addr().Unmap()
		bits := 48
		if addr.Is4() {
			bits = 24
		}
		peers[netip.PrefixFrom(addr, bits).Masked()] = true
		oldest = max(oldest, age)
	}
	for k, f := range t.flows {
		add(k, f.pendingSince)
	}
	if len(peers) >= 3 {
		return oldest
	}
	for k, since := range t.syn {
		if now.Sub(since) > 3*m.threshold || since.Before(t.lastTCP) {
			delete(t.syn, k)
			continue
		}
		add(k, since)
	}
	if len(peers) >= 5 {
		return oldest
	}
	return 0
}
