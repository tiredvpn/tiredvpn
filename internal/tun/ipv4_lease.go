package tun

import (
	"encoding/binary"
	"net"
	"runtime"
)

// A reconnect can acquire a different address even on the same exit. Android
// cannot change the address of an established VPN without replacing its routes.
// Keep the first address on the phone and translate at the relay boundary.
func (cs *ControlServer) hostIP() net.IP {
	if cs.interfaceIP != nil {
		return cs.interfaceIP
	}
	return cs.assignedIP
}

func (cs *ControlServer) pinHostIP(ip net.IP) {
	if runtime.GOOS == "android" && cs.config.StartVPNFn == nil {
		cs.interfaceIP = ip
		cs.interfaceIP6, cs.interfacePeer6 = cs.assignedIP6, cs.serverIP6
	}
}

type ipv4Lease struct{ host, wire [4]byte }

func newIPv4Lease(host, wire net.IP) *ipv4Lease {
	if host == nil || host.Equal(wire) {
		return nil
	}
	if host.To4() == nil || wire.To4() == nil {
		return &ipv4Lease{} // invalid pair: reject IPv4 rather than send a stale source
	}
	return &ipv4Lease{[4]byte(host.To4()), [4]byte(wire.To4())}
}

func (l *ipv4Lease) translate(p []byte, outbound bool) bool {
	if l == nil {
		return true
	}
	if len(p) == 0 {
		return false
	}
	if p[0]>>4 == 6 {
		return true
	}
	from, to := l.host, l.wire
	if !outbound {
		from, to = to, from
	}
	return from != to && rewriteLease(p, from, to, outbound, false)
}

// ICMP errors quote the packet in the opposite direction. A quote may stop
// before the transport checksum, but must contain the entire IPv4 header.
func rewriteLease(p []byte, from, to [4]byte, source, quoted bool) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	h := 4 * int(p[0]&15)
	end := int(binary.BigEndian.Uint16(p[2:]))
	if h < 20 || h > len(p) || end < h || (!quoted && end != len(p)) {
		return false
	}
	off := 16
	if source {
		off = 12
	}
	if [4]byte(p[off:]) != from {
		return false
	}
	body := p[h:min(end, len(p))]
	frag := binary.BigEndian.Uint16(p[6:])
	switch p[9] {
	case 6, 17, 136: // TCP, UDP, UDP-Lite
		pos := 6
		if p[9] == 6 {
			pos = 16
		}
		// With tiny fragments the checksum may live in a later fragment.
		pos -= int(frag&0x1fff) * 8
		if pos >= 0 && pos+2 <= len(body) {
			field := body[pos:]
			if p[9] != 17 || binary.BigEndian.Uint16(field) != 0 {
				adjustLeaseSum(field, from, to)
				if p[9] != 6 && binary.BigEndian.Uint16(field) == 0 {
					binary.BigEndian.PutUint16(field, 0xffff)
				}
			}
		} else if pos >= 0 && !quoted && frag&0x2000 == 0 {
			return false
		}
	case 1:
		if !quoted && frag&0x1fff == 0 {
			if len(body) < 8 {
				return false
			}
			switch body[0] {
			case 3, 4, 5, 11, 12:
				if frag&0x2000 != 0 || !rewriteLease(body[8:], from, to, !source, true) {
					return false
				}
				body[2], body[3] = 0, 0
				binary.BigEndian.PutUint16(body[2:], leaseChecksum(body))
			}
		}
	}
	adjustLeaseSum(p[10:], from, to)
	copy(p[off:], to[:])
	return true
}

// RFC 1624, replacing the two words of the address in the IP or pseudo header.
func adjustLeaseSum(field []byte, from, to [4]byte) {
	sum := uint32(^binary.BigEndian.Uint16(field))
	for _, i := range []int{0, 2} {
		sum += uint32(^binary.BigEndian.Uint16(from[i:])) + uint32(binary.BigEndian.Uint16(to[i:]))
	}
	binary.BigEndian.PutUint16(field, foldLeaseSum(sum))
}

func leaseChecksum(p []byte) uint16 {
	var sum uint32
	for len(p) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) != 0 {
		sum += uint32(p[0]) << 8
	}
	return foldLeaseSum(sum)
}

func foldLeaseSum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
