package strategy

import (
	"context"
	"errors"
	"net"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tiredvpn/tiredvpn/internal/endpoint"
	"github.com/tiredvpn/tiredvpn/internal/protect"
)

type reportingTarget struct{ *targetStrategy }

func (*reportingTarget) reportsTCPConnect() {}

// Stall between ProtectDialer's dial-start and connected hooks, as for a SYN
// with no reply. Control never lets a packet out; even IPv4-only builders can
// exercise a logical IPv6 target.
func stallTCP(ctx context.Context) (net.Conn, error) {
	d := protect.ProtectDialer{Dialer: &net.Dialer{Control: func(string, string, syscall.RawConn) error {
		<-ctx.Done()
		return ctx.Err()
	}}}
	return d.DialContext(ctx, "tcp4", "127.0.0.1:995")
}

func newFallbackManager(t *testing.T, family endpoint.FamilyPolicy) (*Manager, endpoint.Endpoint) {
	t.Helper()
	ep := endpoint.Endpoint{V6: "[2001:db8::1]:995", V4: "192.0.2.1:995", Secret: "first"}
	// Don't share the pin or health between synctest bubbles.
	sel, err := endpoint.NewSelector(endpoint.Config{
		Endpoints: []endpoint.Endpoint{ep, {V4: "192.0.2.2:995", Secret: "second", Order: 1}},
		Family:    family,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("unexpected extra family probe")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Only the starting address has been probed. A switch must dial the
	// sibling directly, without spending another probe on it.
	first, _ := sel.Current()
	sel.ReportProbe(first, true, time.Millisecond)
	m := NewManager()
	m.endpoints = sel
	t.Cleanup(m.Close)
	return m, ep
}

func TestProbedIPv6StallFallsBackToIPv4(t *testing.T) {
	for _, path := range []string{"fast", "scan", "polling", "queued"} {
		t.Run(path, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, ep := newFallbackManager(t, endpoint.PreferV6)
				// SOCKS gives the pool 45s, the pool gives Connect 30s.
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				var queue time.Duration
				if path == "queued" {
					// The scan's half-cycle cut and the IPv6 timer coincide:
					// 14s left, 4s in a local queue, then 3s waiting for TCP.
					time.Sleep(16 * time.Second)
					queue = 4 * time.Second
				} else {
					time.Sleep(time.Nanosecond) // just under the full attempt budget
				}
				var targets []string
				for i, id := range []string{"first", "polling", "third", "fourth"} {
					s := &reportingTarget{&targetStrategy{mgr: m, id: id, priority: i + 1}}
					s.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
						targets = append(targets, addr)
						if m.GetServerAddr(ctx) != addr || string(dialSecret(ctx, nil)) != ep.Secret {
							t.Fatalf("wrong dial address or secret for %s", addr)
						}
						if addr == ep.V4 {
							c, peer := net.Pipe()
							peer.Close()
							return c, nil
						}
						time.Sleep(queue)
						if id == "polling" {
							var cancel context.CancelFunc
							ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
							defer cancel()
						}
						return stallTCP(ctx)
					}
					m.Register(s)
					if (i == 0 && path == "fast") || (id == "polling" && path == "polling") {
						markConnected(m, s)
					}
				}

				start := time.Now()
				conn, s, got, ok, err := m.ConnectSession(ctx, "")
				if err != nil {
					t.Fatalf("connect after %v: %v (targets %v)", time.Since(start), err, targets)
				}
				conn.Close()
				if elapsed := time.Since(start) - queue; elapsed != 3*time.Second || !slices.Equal(targets, []string{ep.V6, ep.V4}) {
					t.Fatalf("IPv4 after %v, targets %v; want one stalled IPv6 dial then IPv4 at 3s", elapsed, targets)
				}
				if pin, _ := m.endpoints.Current(); !ok || got.Addr != ep.V4 || got != pin {
					t.Fatalf("session %v (ok=%t), pin %v; want %s", got, ok, pin, ep.V4)
				}
				if st := endpointState(t, m, ep.V6); st.ConsecutiveFailures != 1 || !st.CooldownUntil.IsZero() {
					t.Fatalf("one stalled dial should count as a failed probe, not park IPv6: %+v", st)
				}
				if st := m.GetCircuitBreakerStats()[s.ID()]; !st.LastFailure.IsZero() {
					t.Fatalf("charged the transport for a stalled address: %+v", st)
				}
			})
		})
	}
}

func TestIPv6FallbackRechecksSibling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, ep := newFallbackManager(t, endpoint.PreferV6)
		s := &reportingTarget{&targetStrategy{mgr: m, id: "test", priority: 1}}
		s.dial = func(ctx context.Context, _, _ string) (net.Conn, error) { return stallTCP(ctx) }
		m.Register(s)
		time.AfterFunc(time.Second, func() { m.endpoints.SetReachable(ep.V4, false) })
		_, _, err := m.Connect(t.Context(), "")
		if !errors.Is(err, ErrCycleUnanswered) || errors.Is(err, context.Canceled) {
			t.Fatalf("lost IPv4 during dial: got %v, want unanswered cycle, not caller cancellation", err)
		}
		if pin, _ := m.endpoints.Current(); pin.Addr != ep.V6 || !slices.Equal(s.seenTargets(), []string{ep.V6}) {
			t.Fatalf("targets %v, pin %v; IPv4 is no longer reachable", s.seenTargets(), pin)
		}
	})
}

func TestIPv6FallbackKeepsLocalWaitAndConnectedHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, ep := newFallbackManager(t, endpoint.PreferV6)
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		s := &reportingTarget{&targetStrategy{mgr: m, id: "slow", priority: 1}}
		s.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != ep.V6 {
				t.Fatalf("left a live IPv6 address for %s", addr)
			}
			time.Sleep(4 * time.Second) // waiting locally before the dial
			c, err := (&protect.ProtectDialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(7 * time.Second) // slow handshake on a connected socket
			if err := ctx.Err(); err != nil {
				c.Close()
				t.Fatalf("interrupted handshake: %v", err)
			}
			return c, nil
		}
		m.Register(s)
		conn, _, err := m.Connect(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
}

func TestIPv6FallbackRespectsPolicyAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family endpoint.FamilyPolicy
		after  time.Duration
	}{
		{"cancel", endpoint.PreferV6, time.Second},
		{"v6-only", endpoint.V6Only, 5 * time.Second},
		{"v4-only", endpoint.V4Only, 5 * time.Second},
		{"prefer-v4", endpoint.PreferV4, 5 * time.Second},
		{"no-route", endpoint.PreferV6, 5 * time.Second},
		{"parked", endpoint.PreferV6, 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, ep := newFallbackManager(t, tc.family)
				switch tc.name {
				case "no-route":
					m.endpoints.SetReachable(ep.V4, false)
				case "parked":
					v4, _ := m.endpoints.CandidateForAddr(ep.V4)
					m.endpoints.ReportSilent(v4)
				}
				pin, _ := m.endpoints.Current()
				s := &reportingTarget{&targetStrategy{mgr: m, id: "test", priority: 1}}
				s.dial = func(ctx context.Context, _, _ string) (net.Conn, error) { return stallTCP(ctx) }
				m.Register(s)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				time.AfterFunc(tc.after, cancel)
				_, _, err := m.Connect(ctx, "")
				if !errors.Is(err, context.Canceled) || !slices.Equal(s.seenTargets(), []string{pin.Addr}) {
					t.Fatalf("targets %v, err %v; want only %v until cancellation", s.seenTargets(), err, pin)
				}
				if got, _ := m.endpoints.Current(); got != pin || endpointState(t, m, pin.Addr).ConsecutiveFailures != 0 {
					t.Fatalf("cancellation moved or charged the pin: %+v", m.endpoints.Snapshot())
				}
			})
		})
	}
}
