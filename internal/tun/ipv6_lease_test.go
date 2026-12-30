package tun

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestIPv6Lease(t *testing.T) {
	host, wire := net.ParseIP("fd00:8::6405"), net.ParseIP("2001:db8:4:5:6:7:8:6406")
	cb := RelayCallbacks{lease6: newIPv6Lease(host, wire)}
	checksum := func(p []byte) uint16 {
		pseudo := append([]byte{}, p[8:40]...)
		pseudo = append(pseudo, 0, 0, p[4], p[5], 0, 0, 0, p[6])
		return leaseChecksum(append(pseudo, p[40:]...))
	}
	var quote []byte
	for proto, pos := range map[byte]int{6: 16, 17: 6, 58: 2} {
		for _, up := range []bool{true, false} {
			p := make([]byte, 61)
			p[0], p[5], p[6], p[40], p[60] = 0x60, 21, proto, 128, 9
			off, from, to := 8, host, wire
			if !up {
				off, from, to = 24, wire, host
			}
			copy(p[off:], from)
			binary.BigEndian.PutUint16(p[40+pos:], checksum(p))
			if !cb.translateLease(p, up) || !to.Equal(net.IP(p[off:off+16])) || checksum(p) != 0 {
				t.Fatalf("proto=%d up=%v", proto, up)
			}
			if proto == 17 && up {
				quote = p
			}
		}
	}
	p := append(make([]byte, 48), quote...)
	p[0], p[5], p[6], p[40] = 0x60, byte(len(p)-40), 58, 2
	copy(p[24:], wire)
	binary.BigEndian.PutUint16(p[42:], checksum(p))
	if !cb.translateLease(p, false) || checksum(p) != 0 || checksum(p[48:]) != 0 || !host.Equal(net.IP(p[56:72])) {
		t.Fatal("invalid Packet Too Big or quoted UDP")
	}
	cb.lease6 = newIPv6Lease(host, nil)
	if cb.translateLease(p[48:], true) {
		t.Fatal("forwarded IPv6 after loss of dual stack")
	}
}
