package client

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tiredvpn/tiredvpn/internal/endpoint"
	"github.com/tiredvpn/tiredvpn/internal/strategy"
)

// stuckStrategy reports where the client is and stays there: in a probe that
// ignores its context, or in a TUN handshake the exit never answers.
type stuckStrategy struct {
	t          *testing.T
	stuckProbe bool
	once       sync.Once
	reached    chan struct{}
	release    chan struct{}
}

func (s *stuckStrategy) Name() string         { return "stuck" }
func (s *stuckStrategy) ID() string           { return "stuck" }
func (s *stuckStrategy) Priority() int        { return 1 }
func (s *stuckStrategy) RequiresServer() bool { return true }
func (s *stuckStrategy) Description() string  { return "never gets anywhere" }
func (s *stuckStrategy) Probe(context.Context, string) error {
	if s.stuckProbe {
		s.once.Do(func() { close(s.reached) })
		<-s.release
	}
	return nil
}
func (s *stuckStrategy) Connect(context.Context, string) (net.Conn, error) {
	cli, srv := net.Pipe()
	s.t.Cleanup(func() { cli.Close(); srv.Close() })
	go func() {
		if _, err := io.ReadFull(srv, make([]byte, 8)); err == nil {
			s.once.Do(func() { close(s.reached) })
		}
	}()
	return cli, nil
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// TestASignalStopsAClientThatIsNotConnected: once the client takes SIGTERM
// over, every stage before the tunnel is up has to act on it too, or the
// service manager waits out its stop timeout and kills the process.
func TestASignalStopsAClientThatIsNotConnected(t *testing.T) {
	for _, tc := range []struct {
		name              string
		serverUp          bool
		stuckProbe, probe bool
		ownsFd            bool
	}{
		{name: "waiting for network", ownsFd: true},
		{name: "handshake unanswered", serverUp: true, ownsFd: true},
		{name: "probing strategies", serverUp: true, stuckProbe: true, probe: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := closedPort(t)
			if tc.serverUp {
				addr = acceptAll(t)
			}
			m := strategy.NewManager()
			if err := m.SetEndpoints([]endpoint.Endpoint{{Name: "exit", V4: addr}}, endpoint.V4Only); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(endpoint.ResetSharedSelectors)
			s := &stuckStrategy{t: t, stuckProbe: tc.stuckProbe, reached: make(chan struct{}), release: make(chan struct{})}
			t.Cleanup(func() { close(s.release) })
			m.Register(s)
			m.SetConnectivityChecker(strategy.NewConnectivityChecker(addr, time.Second, false))

			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { unix.Close(fds[1]) })
			if !tc.ownsFd {
				t.Cleanup(func() { unix.Close(fds[0]) })
			}

			cfg := &Config{ServerAddr: addr, TunMode: true, TunFd: fds[0], TunName: "stop0", TunMTU: 1280,
				TunIP: "10.8.0.2", TunPeerIP: "10.8.0.1", TunIPv6Policy: "off"}
			run := runTUNMode
			if tc.probe {
				run = runProbeAndServe
			}
			sig := make(chan os.Signal, 1)
			done := make(chan error, 1)
			go func() { done <- run(cfg, m, sig) }()

			if tc.serverUp {
				select {
				case <-s.reached:
				case err := <-done:
					t.Fatalf("the client ended before the signal: %v", err)
				case <-time.After(5 * time.Second):
					t.Fatal("the client never got to the stage under test")
				}
			} else {
				select {
				case err := <-done:
					t.Fatalf("the client ended before the signal: %v", err)
				case <-time.After(500 * time.Millisecond):
				}
			}

			sig <- syscall.SIGTERM
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("a requested stop came back as a failure: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the client did not stop on SIGTERM")
			}

			if tc.ownsFd {
				if n, err := unix.Read(fds[1], make([]byte, 1)); n != 0 || err != nil {
					t.Fatalf("the TUN is still open after the stop: read %d, %v", n, err)
				}
			}
		})
	}
}

// lingeringStrategy is a transport that does not come back from the
// cancellation at once: its conn's Close holds until letGo. A Close that
// sends what it has queued first, as the polling and ICMP transports' do,
// is the real thing this stands for.
type lingeringStrategy struct {
	t                   *testing.T
	dialled             chan struct{} // closed once the strategy handed out its conn
	letGo               chan struct{} // Close returns once closed
	closing             chan struct{} // closed once a conn's Close was entered
	dialOnce, closeOnce sync.Once
}

func (s *lingeringStrategy) Name() string                        { return "lingering" }
func (s *lingeringStrategy) ID() string                          { return "lingering" }
func (s *lingeringStrategy) Priority() int                       { return 1 }
func (s *lingeringStrategy) Probe(context.Context, string) error { return nil }
func (s *lingeringStrategy) RequiresServer() bool                { return true }
func (s *lingeringStrategy) Description() string                 { return "takes its time to let go" }
func (s *lingeringStrategy) Connect(context.Context, string) (net.Conn, error) {
	cli, srv := net.Pipe()
	s.t.Cleanup(func() { cli.Close(); srv.Close() })
	go func() { _, _ = io.Copy(io.Discard, srv) }() // takes the request, says nothing
	s.dialOnce.Do(func() { close(s.dialled) })
	return &lingeringConn{Conn: cli, s: s}, nil
}

type lingeringConn struct {
	net.Conn
	s *lingeringStrategy
}

func (c *lingeringConn) Close() error {
	c.s.closeOnce.Do(func() { close(c.s.closing) })
	<-c.s.letGo
	return c.Conn.Close()
}

// TestASignalWaitsForTheConnectItCancelled: the stop on a signal must not
// give up on the Start it cancelled. It used to stop waiting after five
// seconds and tear the TUN down underneath a Start still running - which
// could then go on to install the tunnel's routes and its IPv6 leak block
// on a device already closed, leaving both on the host. Start owns the
// device until it returns; the stop follows it.
func TestASignalWaitsForTheConnectItCancelled(t *testing.T) {
	addr := closedPort(t)
	m := strategy.NewManager()
	if err := m.SetEndpoints([]endpoint.Endpoint{{Name: "exit", V4: addr}}, endpoint.V4Only); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(endpoint.ResetSharedSelectors)
	s := &lingeringStrategy{t: t, dialled: make(chan struct{}), letGo: make(chan struct{}), closing: make(chan struct{})}
	// A Close left running at the end of the test must not hang the process.
	t.Cleanup(func() {
		select {
		case <-s.letGo:
		default:
			close(s.letGo)
		}
	})
	m.Register(s)

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fds[1]) })

	cfg := &Config{ServerAddr: addr, TunMode: true, TunFd: fds[0], TunName: "stop1", TunMTU: 1280,
		TunIP: "10.8.0.2", TunPeerIP: "10.8.0.1", TunIPv6Policy: "off"}
	sig := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- runTUNMode(cfg, m, sig) }()

	select {
	case <-s.dialled:
	case err := <-done:
		t.Fatalf("the client ended before the signal: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the client never got to its connect")
	}

	sig <- syscall.SIGTERM
	select {
	case <-s.closing:
	case err := <-done:
		t.Fatalf("the client ended without closing the connect's conn: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the signal did not close the connect's conn")
	}
	// The conn is held in its Close, so the connect is cancelled and cannot
	// return. Held past the five seconds the stop used to wait.
	select {
	case err := <-done:
		t.Fatalf("the client stopped while its Start was still running: %v", err)
	case <-time.After(6 * time.Second):
	}

	close(s.letGo)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a requested stop came back as a failure: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the client did not stop once its Start returned")
	}
	if n, err := unix.Read(fds[1], make([]byte, 1)); n != 0 || err != nil {
		t.Fatalf("the TUN is still open after the stop: read %d, %v", n, err)
	}
}
