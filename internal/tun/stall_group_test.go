package tun

import (
	"net/netip"
	"testing"
	"time"
)

func TestStallCancelledOpens(t *testing.T) {
	ft := newFlowTable()
	pkt := append([]byte(nil), fixtureFlows(t)[0].data...)
	ft.up(pkt, time.Now())
	if len(ft.syn) != 1 {
		t.Fatal("missing open")
	}
	ft.lastTCP = time.Now().Add(time.Second)
	retry := ft.lastTCP.Add(time.Second)
	ft.up(pkt, retry)
	ft.up(pkt, retry.Add(time.Second))
	for _, since := range ft.syn {
		if !since.Equal(retry) {
			t.Fatal("expected first retry after recovery")
		}
	}
	pkt[int(pkt[0]&15)*4+13] = 4 // RST
	ft.up(pkt, time.Now())
	if len(ft.syn) != 0 {
		t.Fatal("cancelled open still counted")
	}
}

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
		mon.now = func() time.Time { return start.Add(4 * mon.threshold) }
		if !mon.unanswered(f) {
			t.Fatal("confirmation latency erased evidence")
		}
		ft.lastTCP = mon.now()
		if mon.unanswered(f) {
			t.Fatal("recovery during confirmation ignored")
		}
	}
}
