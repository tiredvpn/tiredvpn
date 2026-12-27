package tun

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// TestRootAStoppedClientLeavesTheHostClean: a client that was up, stopped
// after its Start returned - the order the client keeps on a signal, Start
// joined and then Stop - leaves nothing on the host: no tunnel route, no
// IPv6 leak block, no link.
//
// That order is what a signal while connecting relies on. The stop there
// used to give up on Start after five seconds, and a Start that outlived it
// went on installing these on a device Stop had already torn down; the
// process then exited with the leak block in the kernel. Keyed on the
// interface name, that table outlives it: the host's IPv6 stays rejected
// until someone deletes it by hand. The interleaving itself is not run here
// - it is excluded by the join, and TestASignalWaitsForTheConnectItCancelled
// in the client package holds Start past the old five seconds. This test is
// the teardown's own ground truth, on a real TUN.
//
// Run as rootOnly (sudo unshare -n, TIREDVPN_NETNS_TESTS=1).
func TestRootAStoppedClientLeavesTheHostClean(t *testing.T) {
	rootOnly(t)

	const name, route = "tvstop0", "10.99.0.0/16" // not a default route
	m := newPipeManager(t)                        // answers the handshake, says nothing after
	v, err := NewVPNClient(VPNConfig{
		TunName:    name,
		MTU:        1280,
		LocalIP:    callsiteClientIP,
		RemoteIP:   callsiteServerIP,
		Routes:     []string{route},
		ServerAddr: "203.0.113.10:443",
		Manager:    m,
		IPv6Policy: IPv6PolicyBlock, // the leak block goes in after the handshake
	})
	if err != nil {
		t.Fatalf("NewVPNClient: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan error, 1)
	go func() { started <- v.Start(ctx) }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
	case <-time.After(10 * time.Second):
		v.Stop()
		t.Fatal("Start did not return")
	}

	// What the tunnel put on the host: without these the rest proves nothing.
	if !tableExists(t, name) {
		v.Stop()
		t.Fatal("the leak block is not up after Start")
	}
	if !tunnelRouteExists(t, name, route) {
		v.Stop()
		t.Fatal("the tunnel route is not installed after Start")
	}

	// Start has returned (read above), which is what the client waits for on
	// a signal before it tears down.
	cancel()
	v.Stop()

	if tableExists(t, name) {
		t.Fatalf("the leak block %s outlived the stop", v6BlockTableName(name))
	}
	if tunnelRouteExists(t, name, route) {
		t.Fatal("the tunnel route outlived the stop")
	}
	if _, err := netlink.LinkByName(name); err == nil {
		t.Fatal("the tunnel link outlived the stop")
	}
}

// tunnelRouteExists reports whether dst is routed through the link named
// ifName.
func tunnelRouteExists(t *testing.T, ifName, dst string) bool {
	t.Helper()
	link, err := netlink.LinkByName(ifName)
	if err != nil {
		return false
	}
	_, network, err := net.ParseCIDR(dst)
	if err != nil {
		t.Fatalf("ParseCIDR(%s): %v", dst, err)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Dst: network}, netlink.RT_FILTER_DST)
	if err != nil {
		t.Fatalf("listing routes for %s: %v", dst, err)
	}
	for _, r := range routes {
		if r.LinkIndex == link.Attrs().Index {
			return true
		}
	}
	return false
}
