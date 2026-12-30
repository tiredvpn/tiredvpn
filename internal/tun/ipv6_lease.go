package tun

import (
	"encoding/binary"
	"net"
)

func (cs *ControlServer) hostIP6() net.IP {
	if cs.interfaceIP != nil {
		return cs.interfaceIP6
	}
	return cs.assignedIP6
}

func (cs *ControlServer) hostPeer6() net.IP {
	if cs.interfaceIP != nil {
		return cs.interfacePeer6
	}
	return cs.serverIP6
}

type ipv6Lease struct{ host, wire [16]byte }

func newIPv6Lease(host, wire net.IP) *ipv6Lease {
	if host.Equal(wire) {
		return nil
	}
	// Never forward IPv6 when only one side negotiated it. Android keeps
	// claiming ::/0 until the session ends, even on a v4-only exit.
	if host.To16() == nil || wire.To16() == nil || host.To4() != nil || wire.To4() != nil {
		return &ipv6Lease{}
	}
	return &ipv6Lease{[16]byte(host), [16]byte(wire)}
}

func (cb *RelayCallbacks) translateLease(p []byte, outbound bool) bool {
	if len(p) == 0 || p[0]>>4 != 6 {
		return cb.lease.translate(p, outbound)
	}
	if cb.lease6 == nil {
		return true
	}
	from, to := cb.lease6.host, cb.lease6.wire
	if !outbound {
		from, to = to, from
	}
	return from != to && rewriteLease6(p, from, to, outbound, false)
}

func rewriteLease6(p []byte, from, to [16]byte, source, quoted bool) bool {
	if len(p) < 40 || p[0]>>4 != 6 {
		return false
	}
	end := 40 + int(binary.BigEndian.Uint16(p[4:]))
	off := 24
	if source {
		off = 8
	}
	if (!quoted && end != len(p)) || [16]byte(p[off:]) != from {
		return false
	}
	body, next := p[40:min(end, len(p))], p[6]
	fragmented := false
	for next == 0 || next == 60 || next == 44 {
		if len(body) < 8 {
			return false
		}
		n := (int(body[1]) + 1) * 8
		if next == 44 {
			n = 8
			frag := binary.BigEndian.Uint16(body[2:])
			if frag&0xfff8 != 0 {
				// RFC 7112 requires the transport header in fragment zero.
				copy(p[off:], to[:])
				return true
			}
			fragmented = frag&1 != 0
		}
		if n > len(body) {
			return false
		}
		next, body = body[0], body[n:]
	}
	pos := 6
	switch next {
	case 6:
		pos = 16
	case 17, 136:
	case 58:
		pos = 2
		if !quoted && len(body) >= 8 && body[0] < 128 {
			// An ICMPv6 error covers both the pseudo-header and a quote
			// of the reverse direction, possibly truncated before its checksum.
			if fragmented || !rewriteLease6(body[8:], from, to, !source, true) {
				return false
			}
			copy(p[off:], to[:])
			clear(body[2:4])
			sum := uint32(^leaseChecksum(p[8:40])) + uint32(len(body)) + 58 + uint32(^leaseChecksum(body))
			binary.BigEndian.PutUint16(body[2:], foldLeaseSum(sum))
			return true
		}
	default:
		// Unknown pseudo-header semantics (including routing headers).
		return false
	}
	if len(body) >= pos+2 {
		field := body[pos:]
		udp := next == 17 || next == 136
		if udp && binary.BigEndian.Uint16(field) == 0 {
			return false
		}
		for i := 0; i < 16; i += 4 {
			adjustLeaseSum(field, [4]byte(from[i:]), [4]byte(to[i:]))
		}
		if udp && binary.BigEndian.Uint16(field) == 0 {
			binary.BigEndian.PutUint16(field, 0xffff)
		}
	} else if !quoted {
		return false
	}
	copy(p[off:], to[:])
	return true
}
