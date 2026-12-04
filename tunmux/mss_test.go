package tunmux

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/maisem/tailmix/packetmap"
)

const (
	tcpFlagSYN = 0x02
	tcpFlagACK = 0x10
)

// testTCP builds a TCP packet from src to dst with the given flags and TCP
// options, and a valid TCP checksum (and IPv4 header checksum).
func testTCP(src, dst netip.Addr, flags byte, options []byte) []byte {
	for len(options)%4 != 0 {
		options = append(options, 0)
	}
	tcp := make([]byte, 20+len(options))
	binary.BigEndian.PutUint16(tcp[0:], 40000)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	tcp[12] = byte(len(tcp)/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 64240)
	copy(tcp[20:], options)

	var ip []byte
	if src.Is4() {
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
		ip[8] = 64
		ip[9] = 6
		s, d := src.As4(), dst.As4()
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		binary.BigEndian.PutUint16(ip[10:], ^onesSum(ip))
	} else {
		ip = make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
		ip[6] = 6
		ip[7] = 64
		s, d := src.As16(), dst.As16()
		copy(ip[8:], s[:])
		copy(ip[24:], d[:])
	}
	pkt := append(ip, tcp...)
	binary.BigEndian.PutUint16(pkt[len(ip)+16:], ^tcpChecksumSum(pkt))
	return pkt
}

// onesSum returns the 16-bit ones' complement sum of b.
func onesSum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		sum += w
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// tcpChecksumSum returns the ones' complement sum of pkt's TCP segment and
// pseudo-header. It is 0xffff when the TCP checksum is valid.
func tcpChecksumSum(pkt []byte) uint16 {
	var pseudo, tcp []byte
	if pkt[0]>>4 == 4 {
		tcp = pkt[int(pkt[0]&0x0f)*4:]
		pseudo = append(pseudo, pkt[12:20]...)
	} else {
		tcp = pkt[40:]
		pseudo = append(pseudo, pkt[8:40]...)
	}
	pseudo = append(pseudo, 0, 6, byte(len(tcp)>>8), byte(len(tcp)))
	return onesSum(append(pseudo, tcp...))
}

// testMSS returns the MSS option of pkt's TCP header, or 0.
func testMSS(pkt []byte) int {
	tcp := pkt[40:]
	if pkt[0]>>4 == 4 {
		tcp = pkt[int(pkt[0]&0x0f)*4:]
	}
	for i := 20; i < int(tcp[12]>>4)*4; {
		switch tcp[i] {
		case 0:
			return 0
		case 1:
			i++
			continue
		case 2:
			return int(binary.BigEndian.Uint16(tcp[i+2:]))
		}
		i += int(tcp[i+1])
	}
	return 0
}

func TestClampTCPMSS(t *testing.T) {
	v4src, v4dst := netip.MustParseAddr("172.17.0.3"), netip.MustParseAddr("44.246.238.232")
	v6src, v6dst := netip.MustParseAddr("fd00::3"), netip.MustParseAddr("2600:1f14::1")
	mss := func(v uint16) []byte { return []byte{2, 4, byte(v >> 8), byte(v)} }
	// A Linux SYN: MSS first, then SACK permitted, timestamps and window scale.
	linuxOptions := append(mss(1460), 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 10)
	for _, test := range []struct {
		name    string
		pkt     []byte
		mtu     int
		changed bool
		wantMSS int
	}{
		{"ipv4 syn", testTCP(v4src, v4dst, tcpFlagSYN, linuxOptions), 1280, true, 1240},
		{"ipv4 syn-ack", testTCP(v4src, v4dst, tcpFlagSYN|tcpFlagACK, mss(1460)), 1280, true, 1240},
		{"ipv6 syn", testTCP(v6src, v6dst, tcpFlagSYN, mss(1440)), 1280, true, 1220},
		{"odd offset", testTCP(v4src, v4dst, tcpFlagSYN, append([]byte{1}, mss(65495)...)), 1280, true, 1240},
		{"two nops", testTCP(v4src, v4dst, tcpFlagSYN, append([]byte{1, 1}, mss(9000)...)), 1280, true, 1240},
		{"already small", testTCP(v4src, v4dst, tcpFlagSYN, mss(1240)), 1280, false, 1240},
		{"not syn", testTCP(v4src, v4dst, tcpFlagACK, mss(1460)), 1280, false, 1460},
		{"no mss", testTCP(v4src, v4dst, tcpFlagSYN, []byte{4, 2}), 1280, false, 0},
		{"after end of options", testTCP(v4src, v4dst, tcpFlagSYN, append([]byte{0}, mss(1460)...)), 1280, false, 0},
		{"tiny mtu", testTCP(v4src, v4dst, tcpFlagSYN, mss(1460)), 40, false, 1460},
	} {
		t.Run(test.name, func(t *testing.T) {
			pkt := append([]byte(nil), test.pkt...)
			if got := clampTCPMSS(pkt, test.mtu); got != test.changed {
				t.Fatalf("clampTCPMSS = %v, want %v", got, test.changed)
			}
			if got := testMSS(pkt); got != test.wantMSS {
				t.Errorf("MSS = %d, want %d", got, test.wantMSS)
			}
			if sum := tcpChecksumSum(pkt); sum != 0xffff {
				t.Errorf("TCP checksum invalid after clamp: sum = %#04x", sum)
			}
			if !test.changed && string(pkt) != string(test.pkt) {
				t.Error("packet changed")
			}
		})
	}
}

func TestClampTCPMSSIgnoresOtherPackets(t *testing.T) {
	src, dst := netip.MustParseAddr("172.17.0.3"), netip.MustParseAddr("44.246.238.232")
	syn := testTCP(src, dst, tcpFlagSYN, []byte{2, 4, 0x05, 0xb4})
	fragment := append([]byte(nil), syn...)
	binary.BigEndian.PutUint16(fragment[6:], 1) // fragment offset 8
	for _, test := range []struct {
		name string
		pkt  []byte
	}{
		{"udp", testUDP(src, dst)},
		{"later fragment", fragment},
		{"truncated tcp header", syn[:30]},
		{"truncated options", syn[:41]},
		{"bad data offset", func() []byte { p := append([]byte(nil), syn...); p[32] = 0xf0; return p }()},
		{"empty", nil},
		{"garbage", []byte{0x45}},
	} {
		t.Run(test.name, func(t *testing.T) {
			pkt := append([]byte(nil), test.pkt...)
			if clampTCPMSS(pkt, 1280) {
				t.Fatal("clampTCPMSS changed the packet")
			}
			if string(pkt) != string(test.pkt) {
				t.Fatal("packet bytes changed")
			}
		})
	}
}

func FuzzClampTCPMSS(f *testing.F) {
	f.Add(testTCP(netip.MustParseAddr("172.17.0.3"), netip.MustParseAddr("44.246.238.232"), tcpFlagSYN, []byte{1, 2, 4, 0x05, 0xb4}), 1280)
	f.Add(testTCP(netip.MustParseAddr("fd00::3"), netip.MustParseAddr("2600:1f14::1"), tcpFlagSYN, []byte{2, 4, 0x05, 0xa0}), 1280)
	f.Fuzz(func(t *testing.T, pkt []byte, mtu int) {
		valid := len(pkt) >= 40 && (pkt[0]>>4 == 6 || pkt[0]>>4 == 4 && len(pkt) >= int(pkt[0]&0x0f)*4+20) && tcpChecksumSum(pkt) == 0xffff
		if clampTCPMSS(pkt, mtu) && valid && tcpChecksumSum(pkt) != 0xffff {
			t.Fatal("clamp broke a valid TCP checksum")
		}
	})
}

func TestMuxClampsForwardedSYN(t *testing.T) {
	host := NewChanTUN("host", 1)
	work := NewChanTUN("work", 1)
	hostNAT := netip.MustParseAddr("100.127.0.1")
	canonicalSelf := netip.MustParseAddr("100.65.0.10")
	server := netip.MustParseAddr("44.246.238.232")
	table := packetmap.Table{
		Destinations: new(bart.Table[packetmap.Destination]),
		Sources: map[packetmap.SourceKey]packetmap.Source{
			{ProfileID: "work"}: {HostIP: hostNAT, CanonicalIP: canonicalSelf},
		},
	}
	table.Destinations.Insert(netip.MustParsePrefix("0.0.0.0/0"), packetmap.Destination{ProfileID: "work", CanonicalIP: server})
	mux := NewMux(host, map[string]*ChanTUN{"work": work}, packetmap.New(table), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mux.Run(ctx, host)

	// A container's SYN after the host masquerades it: MSS for a 1500 MTU.
	injectTestOutbound(t, host, testTCP(hostNAT, server, tcpFlagSYN, []byte{2, 4, 0x05, 0xb4}))
	select {
	case owned := <-work.outbound[0]:
		got := takeTestPacket(owned)
		if mss := testMSS(got); mss != chanTUNMTU-40 {
			t.Errorf("profile packet MSS = %d, want %d", mss, chanTUNMTU-40)
		}
		if sum := tcpChecksumSum(got); sum != 0xffff {
			t.Errorf("profile packet TCP checksum invalid: sum = %#04x", sum)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for routed packet")
	}
}
