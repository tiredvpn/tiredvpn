package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tiredvpn/tiredvpn/internal/endpoint"
	"github.com/tiredvpn/tiredvpn/internal/strategy"
)

// A cancellation that lands while connect's handshake is under way. The
// AfterFunc closes the dialled conn to cut the handshake short, and that
// close runs in a goroutine of its own, at any moment. Connect used to go on
// to book the handshake's outcome whatever came back - a success included -
// and the callback read the conn from a variable connect was reassigning.

// gatedCloseConn is a pipe end whose Close blocks until release is closed,
// so the AfterFunc's close is still running while the handshake has already
// come back from the cancellation.
type gatedCloseConn struct {
	net.Conn
	closing chan struct{} // closed once Close is entered
	release chan struct{} // Close returns once this is closed
	closes  atomic.Int64
	once    sync.Once
}

func (c *gatedCloseConn) Close() error {
	c.closes.Add(1)
	c.once.Do(func() { close(c.closing) })
	<-c.release
	return c.Conn.Close()
}

// gatedExitStrategy connects at once, like Protocol Confusion, and its exit
// reads the request and does what script says, over a gatedCloseConn. script
// is given said to signal the bytes it wrote are out.
type gatedExitStrategy struct {
	t      *testing.T
	script func(srv net.Conn, said func())
	// answered, when set, is closed once script calls it back: the exit has
	// said its part. For a test that has to cancel after that.
	answered chan struct{}
	last     atomic.Pointer[gatedCloseConn]
}

func (s *gatedExitStrategy) Name() string                        { return "gated" }
func (s *gatedExitStrategy) ID() string                          { return "gated" }
func (s *gatedExitStrategy) Priority() int                       { return 1 }
func (s *gatedExitStrategy) Probe(context.Context, string) error { return nil }
func (s *gatedExitStrategy) RequiresServer() bool                { return true }
func (s *gatedExitStrategy) Description() string                 { return "exit run by the test" }
func (s *gatedExitStrategy) Connect(_ context.Context, _ string) (net.Conn, error) {
	cli, srv := net.Pipe()
	s.t.Cleanup(func() { cli.Close(); srv.Close() })
	go func() {
		if _, err := io.ReadFull(srv, make([]byte, 8)); err != nil {
			return
		}
		s.script(srv, func() {
			if s.answered != nil {
				close(s.answered)
			}
		})
	}()
	c := &gatedCloseConn{Conn: cli, closing: make(chan struct{}), release: make(chan struct{})}
	s.last.Store(c)
	return c, nil
}

// gatedManager is a manager over two listening loopback endpoints with s as
// its only transport: no mux, no gate, so the dial is s.Connect and nothing
// else.
func gatedManager(t *testing.T, s *gatedExitStrategy) (*strategy.Manager, string) {
	t.Helper()
	m := strategy.NewManager()
	a, b := newNetcheckListener(t).addr, newNetcheckListener(t).addr
	if err := m.SetEndpoints([]endpoint.Endpoint{{Name: "a", V4: a}, {Name: "b", V4: b, Order: 1}}, endpoint.V4Only); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(endpoint.ResetSharedSelectors)
	m.Register(s)
	return m, a
}

// connectUntilDialled runs v.connect(ctx) in the background and returns once
// the exit has the request, with the conn it was sent on and the channel
// connect's result arrives on.
func connectUntilDialled(t *testing.T, v *VPNClient, s *gatedExitStrategy, ctx context.Context) (*gatedCloseConn, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- v.connect(ctx) }()
	deadline := time.After(5 * time.Second)
	for {
		if c := s.last.Load(); c != nil {
			return c, done
		}
		select {
		case err := <-done:
			t.Fatalf("connect ended before its handshake: %v", err)
		case <-deadline:
			t.Fatal("the strategy never dialled")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func releaseGated(c *gatedCloseConn) {
	select {
	case <-c.release:
	default:
		close(c.release)
	}
}

// mute takes the request and says nothing.
func mute(srv net.Conn, _ func()) { _, _ = io.Copy(io.Discard, srv) }

// TestACancelledHandshakeIsBookedAsNothing: the client's own cancellation
// ends a handshake the exit never answered. It comes back as the
// cancellation, with no session published on the conn the cancellation
// closed, and it is not the server's silence: nothing is booked against the
// server for a wait the client itself gave up on.
func TestACancelledHandshakeIsBookedAsNothing(t *testing.T) {
	s := &gatedExitStrategy{t: t, script: mute}
	m, a := gatedManager(t, s)

	for round := 1; round <= 3; round++ {
		s.last.Store(nil) // the conn of this round's dial, not the last one's
		t.Cleanup(func() {
			if c := s.last.Load(); c != nil {
				releaseGated(c)
			}
		})
		v := newCallsiteClient(m)
		ctx, cancel := context.WithCancel(t.Context())
		c, done := connectUntilDialled(t, v, s, ctx)

		cancel()
		select {
		case <-c.closing:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the cancellation did not close the dialled conn", round)
		}
		releaseGated(c)
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("round %d: connect came back %v, want the cancellation", round, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the cancelled connect did not return", round)
		}
		if v.conn != nil {
			t.Fatalf("round %d: a cancelled connect published a session", round)
		}
	}

	for _, h := range m.EndpointHealth() {
		if h.Addr == a && h.CooldownUntil.After(time.Now()) {
			t.Fatalf("%s parked after three handshakes the client cancelled itself", a)
		}
	}
}

// TestACancelledHandshakeKeepsWhatItLearned: interrupted after part of the
// exit's answer came in, the handshake learned that the exit answers, which
// ends its run of unanswered handshakes. Dropped with the cancellation, that
// read as the server's silence (P3-7 of the round-9 review).
func TestACancelledHandshakeKeepsWhatItLearned(t *testing.T) {
	s := &gatedExitStrategy{t: t, answered: make(chan struct{}), script: func(srv net.Conn, said func()) {
		_, _ = srv.Write(bareV3Response()[:5]) // the prefix, short of all 9 bytes
		said()
		_, _ = io.Copy(io.Discard, srv)
	}}
	m, _ := gatedManager(t, s)
	t.Cleanup(func() {
		if c := s.last.Load(); c != nil {
			releaseGated(c)
		}
	})

	v := newCallsiteClient(m)
	ctx, cancel := context.WithCancel(t.Context())
	c, done := connectUntilDialled(t, v, s, ctx)
	// The exit's five bytes are in the pipe; the client's prefix read is
	// parked on the last four.
	select {
	case <-s.answered:
	case <-time.After(5 * time.Second):
		t.Fatal("the exit never wrote its part")
	}
	time.Sleep(50 * time.Millisecond) // and the client has read them

	cancel()
	releaseGated(c)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, errHandshakePartlyAnswered) {
			t.Fatalf("a handshake cancelled after a partial answer came back %v, want the cancellation carrying that an answer came in part", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled connect did not return")
	}
}

// TestACancelledHandshakePublishesNoSession: the exit answered in full and
// the handshake is waiting out handshakeFlagsGrace for a flags byte when the
// cancellation comes and closes the conn. The wait ends and doHandshake
// reports a success - on a conn that is closed. Connect used to publish it
// as the tunnel's session; the packet loops then started on a dead conn, and
// a first Start went on to install the tunnel's routes for it.
func TestACancelledHandshakePublishesNoSession(t *testing.T) {
	s := &gatedExitStrategy{t: t, answered: make(chan struct{}), script: func(srv net.Conn, said func()) {
		_, _ = srv.Write(bareV3Response()) // a full bare answer, nothing behind it
		said()
		_, _ = io.Copy(io.Discard, srv)
	}}
	m, _ := gatedManager(t, s)
	t.Cleanup(func() {
		if c := s.last.Load(); c != nil {
			releaseGated(c)
		}
	})

	v := newCallsiteClient(m)
	ctx, cancel := context.WithCancel(t.Context())
	c, done := connectUntilDialled(t, v, s, ctx)
	select {
	case <-s.answered:
	case <-time.After(5 * time.Second):
		t.Fatal("the exit never answered")
	}
	time.Sleep(50 * time.Millisecond) // the client has the answer and is in its grace wait

	cancel()
	releaseGated(c)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a handshake cancelled inside its flags grace came back %v, want the cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled connect did not return")
	}
	if v.conn != nil {
		t.Fatalf("a cancelled connect published the closed conn %T as the session", v.conn)
	}
	if connects, _, _ := v.LifecycleStats(); connects != 0 {
		t.Fatalf("a cancelled handshake counted as %d connects", connects)
	}
}
