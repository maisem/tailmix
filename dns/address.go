package dns

import (
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

// rewriteAddresses replaces A and AAAA records in the Answer section of a
// response whose address is a key of addresses with the mapped effective IP.
// addresses must be the mapping of the single profile that produced the
// answer: a canonical address only identifies a node within its own tailnet.
// Every other record passes through, including addresses outside the
// mapping, authority and additional records, and CNAMEs. A rewritten record
// uses the MagicDNS TTL and the answer loses its DNSSEC and authoritative
// marks, as for CNAME answers finished by MagicDNSNames. When nothing matches
// the original bytes are returned unchanged.
func rewriteAddresses(response []byte, addresses map[netip.Addr]netip.Addr) ([]byte, error) {
	if len(addresses) == 0 {
		return response, nil
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(response); err != nil {
		return nil, err
	}
	changed := false
	for i := range msg.Answers {
		rr := &msg.Answers[i]
		switch body := rr.Body.(type) {
		case *dnsmessage.AResource:
			if effective, ok := addresses[netip.AddrFrom4(body.A)]; ok && effective.Is4() {
				body.A = effective.As4()
				rr.Header.TTL = magicDNSTTL
				changed = true
			}
		case *dnsmessage.AAAAResource:
			if effective, ok := addresses[netip.AddrFrom16(body.AAAA)]; ok && effective.Is6() {
				body.AAAA = effective.As16()
				rr.Header.TTL = magicDNSTTL
				changed = true
			}
		}
	}
	if !changed {
		return response, nil
	}
	msg.AuthenticData = false
	msg.Authoritative = false
	return msg.Pack()
}
