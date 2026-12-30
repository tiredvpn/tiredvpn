package tun

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestIPv4Lease(t *testing.T) {
	host, wire := net.IPv4(10, 8, 100, 6), net.IPv4(10, 8, 100, 3)
	l := newIPv4Lease(host, wire)
	packet := func(proto byte, addr net.IP, src bool, payload []byte) []byte {
		p := make([]byte, 20+len(payload))
		p[0], p[8], p[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		copy(p[12:], []byte{1, 1, 1, 1, 1, 1, 1, 1})
		if src {
			copy(p[12:], addr.To4())
		} else {
			copy(p[16:], addr.To4())
		}
		binary.BigEndian.PutUint16(p[10:], leaseChecksum(p[:20]))
		copy(p[20:], payload)
		if proto == 1 {
			binary.BigEndian.PutUint16(p[22:], leaseChecksum(payload))
		} else {
			pseudo := append(bytes.Clone(p[12:20]), 0, proto, 0, byte(len(payload)))
			pos := 26
			if proto == 6 {
				pos = 36
			}
			binary.BigEndian.PutUint16(p[pos:], leaseChecksum(append(pseudo, payload...)))
		}
		return p
	}
	for _, proto := range []byte{1, 6, 17} {
		for _, up := range []bool{true, false} {
			a, b := host, wire
			if !up {
				a, b = b, a
			}
			body := make([]byte, 23)
			body[0] = 8
			p, want := packet(proto, a, up, body), packet(proto, b, up, body)
			if !l.translate(p, up) || !bytes.Equal(p, want) {
				t.Fatalf("proto %d up %v: %x want %x", proto, up, p, want)
			}
		}
	}
	quote := func(ip net.IP) []byte {
		return append([]byte{3, 4, 0, 0, 0, 0, 5, 0}, packet(17, ip, true, make([]byte, 11))[:28]...)
	}
	p := packet(1, wire, false, quote(wire))
	if !l.translate(p, false) || !bytes.Equal(p, packet(1, host, false, quote(host))) {
		t.Fatal("ICMP quote")
	}
	p = packet(17, host, true, make([]byte, 8))
	clear(p[26:])
	if !l.translate(p, true) || binary.BigEndian.Uint16(p[26:]) != 0 || l.translate(p, true) {
		t.Fatal("UDP zero checksum or unexpected address")
	}
	p = packet(6, host, true, make([]byte, 24))
	want := packet(6, wire, true, make([]byte, 24))
	copy(p[20:], p[36:])
	p = p[:28]
	p[3], p[7] = 28, 2
	clear(p[10:12])
	binary.BigEndian.PutUint16(p[10:], leaseChecksum(p[:20]))
	if !l.translate(p, true) || !bytes.Equal(p[20:], want[36:]) || leaseChecksum(p[:20]) != 0 {
		t.Fatal("fragment containing TCP checksum")
	}
	v6 := make([]byte, 40)
	v6[0] = 0x60
	if !l.translate(v6, false) || l.translate([]byte{0x45}, true) || newIPv4Lease(host, host) != nil {
		t.Fatal("IPv6, malformed or unchanged")
	}
}
