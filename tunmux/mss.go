package tunmux

import "encoding/binary"

// clampTCPMSS lowers the maximum segment size option of a TCP SYN or SYN-ACK
// in pkt so that segments fit a path with the given MTU. It reports whether
// it changed pkt, and updates the TCP checksum to match. Mux applies it in
// both directions with the smaller of the host and profile TUN MTUs.
//
// The host kernel derives the MSS of connections it originates from the
// route MTU. Connections it forwards into the host TUN, such as from
// containers or virtual machines on a bridge with a larger MTU, keep the MSS
// their own stack chose. A server that ignores ICMP "packet too big" then
// sends segments that never cross the tunnel, and the connection stalls. This
// is what iptables' TCPMSS --clamp-mss-to-pmtu target does for Linux routers.
//
// Only IPv4 packets and IPv6 packets with TCP directly after the fixed header
// are clamped. Packets it cannot parse are left unchanged.
func clampTCPMSS(pkt []byte, mtu int) bool {
	var tcp []byte
	var maxMSS int
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		headerLen := int(pkt[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if pkt[9] != 6 || headerLen < 20 || totalLen < headerLen || len(pkt) < totalLen {
			return false
		}
		// Only the first fragment carries the TCP header.
		if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return false
		}
		tcp = pkt[headerLen:totalLen]
		maxMSS = mtu - 40
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if pkt[6] != 6 || len(pkt) < 40+payloadLen {
			return false
		}
		tcp = pkt[40 : 40+payloadLen]
		maxMSS = mtu - 60
	default:
		return false
	}
	if maxMSS <= 0 || len(tcp) < 20 || tcp[13]&0x02 == 0 {
		return false
	}
	headerLen := int(tcp[12]>>4) * 4
	if headerLen < 20 || headerLen > len(tcp) {
		return false
	}
	for i := 20; i < headerLen; {
		switch tcp[i] {
		case 0: // end of option list
			return false
		case 1: // no-operation
			i++
			continue
		}
		if i+1 >= headerLen {
			return false
		}
		n := int(tcp[i+1])
		if n < 2 || i+n > headerLen {
			return false
		}
		if tcp[i] == 2 && n == 4 { // maximum segment size
			if int(binary.BigEndian.Uint16(tcp[i+2:])) <= maxMSS {
				return false
			}
			setTCPUint16(tcp, i+2, uint16(maxMSS))
			return true
		}
		i += n
	}
	return false
}

// setTCPUint16 stores v at tcp[off:off+2] and updates the TCP checksum
// incrementally (RFC 1624). The checksum sums 16-bit words aligned to the
// start of the TCP header, so an odd off changes two words.
func setTCPUint16(tcp []byte, off int, v uint16) {
	word := func(i int) uint32 {
		w := uint32(tcp[i]) << 8
		if i+1 < len(tcp) {
			w |= uint32(tcp[i+1])
		}
		return w
	}
	start, end := off&^1, (off+3)&^1
	sum := uint32(^binary.BigEndian.Uint16(tcp[16:18]))
	for i := start; i < end; i += 2 {
		sum += ^word(i) & 0xffff
	}
	binary.BigEndian.PutUint16(tcp[off:], v)
	for i := start; i < end; i += 2 {
		sum += word(i)
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
}
