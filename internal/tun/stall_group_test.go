package tun

import (
	"net/netip"
	"testing"
	"time"
)

func TestStallAcrossNetworks(t *testing.T) {
	for _, opens := range []bool{false, true} {
		ft := newFlowTable()
		mon := newStallMonitor(ft)
		start := time.Now()
		mon.now = func() time.Time { return start.Add(2 * mon.threshold) }
		add := func(network, host byte) {
			addr := netip.AddrFrom4([4]byte{192, 0, network, host})
			k := flowKey{remote: netip.AddrPortFrom(addr, 443)}
			if opens {
				ft.trackOpen(k, start)
			} else {
				ft.flows[k] = &flowState{pendingSince: start, ignored: true}
			}
		}
		for i := range 10 {
			add(0, byte(i))
		}
		if mon.widespread() != 0 {
			t.Fatal("one network caused a verdict")
		}
		add(1, 1)
		add(2, 1)
		if opens {
			if mon.widespread() != 0 {
				t.Fatal("too few failed opens")
			}
			add(3, 1)
			add(4, 1)
		}
		f, ok := mon.suspect(time.Minute)
		if !ok || !mon.unanswered(f) {
			t.Fatal("control liveness masked widespread stalls")
		}
		ft.lastTCP = mon.now()
		if mon.unanswered(f) {
			t.Fatal("recovery during confirmation ignored")
		}
	}
}
