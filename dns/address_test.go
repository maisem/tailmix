package dns

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestForwarderRewritesOnlyKnownProfileAddresses(t *testing.T) {
	peer4 := netip.MustParseAddr("100.64.0.20")
	peer6 := netip.MustParseAddr("fd7a:115c:a1e0::20")
	self4 := netip.MustParseAddr("100.64.0.10")
	effPeer4 := netip.MustParseAddr("100.127.0.20")
	effPeer6 := netip.MustParseAddr("fd6d:6e65:7400::20")
	effSelf4 := netip.MustParseAddr("100.127.0.1")
	// Another tailnet's node that happens to use an address this profile
	// does not know. It must pass through.
	otherTailnet := netip.MustParseAddr("100.100.1.10")
	public := netip.MustParseAddr("192.0.2.7")
	unknownCGNAT := netip.MustParseAddr("100.101.0.9")

	upstream := map[string]func(uint16, dnsmessage.Type) []byte{
		"peer.corp.example.": func(id uint16, typ dnsmessage.Type) []byte {
			addr := peer4
			if typ == dnsmessage.TypeAAAA {
				addr = peer6
			}
			return upstreamAnswer(t, id, "peer.corp.example.", typ, nil, addr)
		},
		"self.corp.example.": func(id uint16, typ dnsmessage.Type) []byte {
			return upstreamAnswer(t, id, "self.corp.example.", typ, nil, self4)
		},
		"mixed.corp.example.": func(id uint16, typ dnsmessage.Type) []byte {
			return upstreamAnswer(t, id, "mixed.corp.example.", typ, nil, otherTailnet, public, unknownCGNAT)
		},
		// The CNAME path still answers a MagicDNS name with its own records.
		"cname.corp.example.": func(id uint16, typ dnsmessage.Type) []byte {
			return upstreamAnswer(t, id, "cname.corp.example.", typ, []string{"db.home.ts.net."}, peer4)
		},
	}
	f, err := StartProfileDNSForwarder(context.Background(), functionQueryer(func(name string, typ dnsmessage.Type) ([]byte, error) {
		return upstream[name](0, typ), nil
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.SetNames(NewMagicDNSNames(
		[]Domain{{ProfileID: "home", Suffix: "home.ts.net"}},
		[]Record{{ProfileID: "home", Name: "db.home.ts.net", EffectiveIP: netip.MustParseAddr("100.127.0.30")}},
	))
	f.SetAddresses(map[netip.Addr]netip.Addr{
		peer4: effPeer4,
		peer6: effPeer6,
		self4: effSelf4,
	})

	for _, tc := range []struct {
		name string
		typ  dnsmessage.Type
		want []netip.Addr
	}{
		{"peer.corp.example.", dnsmessage.TypeA, []netip.Addr{effPeer4}},
		{"peer.corp.example.", dnsmessage.TypeAAAA, []netip.Addr{effPeer6}},
		{"self.corp.example.", dnsmessage.TypeA, []netip.Addr{effSelf4}},
		{"mixed.corp.example.", dnsmessage.TypeA, []netip.Addr{otherTailnet, public, unknownCGNAT}},
		{"cname.corp.example.", dnsmessage.TypeA, []netip.Addr{netip.MustParseAddr("100.127.0.30")}},
	} {
		got, reply := resolvedAddrs(t, f, tc.name, tc.typ)
		if !slices.Equal(got, tc.want) || reply.RCode != dnsmessage.RCodeSuccess {
			t.Errorf("%s %v resolved to %v (%v), want %v", tc.name, tc.typ, got, reply.RCode, tc.want)
		}
	}
}

func TestRewriteAddressesKeepsUntouchedAnswersByteIdentical(t *testing.T) {
	canonical := netip.MustParseAddr("100.64.0.20")
	response := upstreamAnswer(t, 7, "app.corp.example.", dnsmessage.TypeA, nil, netip.MustParseAddr("192.0.2.7"))
	got, err := rewriteAddresses(response, map[netip.Addr]netip.Addr{canonical: netip.MustParseAddr("100.127.0.20")})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(response) {
		t.Fatal("response without matching addresses was repacked")
	}
	if got, err := rewriteAddresses(response, nil); err != nil || string(got) != string(response) {
		t.Fatalf("nil mapping changed the response: %v", err)
	}
}

func TestRewriteAddressesMarksChangedAnswersAsTailmixRecords(t *testing.T) {
	canonical := netip.MustParseAddr("100.64.0.20")
	effective := netip.MustParseAddr("100.127.0.20")
	response := upstreamAnswer(t, 9, "app.corp.example.", dnsmessage.TypeA, nil, canonical)
	got, err := rewriteAddresses(response, map[netip.Addr]netip.Addr{canonical: effective})
	if err != nil {
		t.Fatal(err)
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(got); err != nil {
		t.Fatal(err)
	}
	if msg.ID != 9 || len(msg.Answers) != 1 {
		t.Fatalf("message = %+v", msg)
	}
	if msg.AuthenticData || msg.Authoritative {
		t.Errorf("rewritten answer keeps AD=%v AA=%v", msg.AuthenticData, msg.Authoritative)
	}
	if ttl := msg.Answers[0].Header.TTL; ttl != magicDNSTTL {
		t.Errorf("rewritten TTL = %d, want %d", ttl, magicDNSTTL)
	}
	if a := msg.Answers[0].Body.(*dnsmessage.AResource).A; netip.AddrFrom4(a) != effective {
		t.Errorf("rewritten address = %v, want %v", netip.AddrFrom4(a), effective)
	}
}

func TestForwardersRewriteUsesOnlyTheRoutesProfile(t *testing.T) {
	canonical := netip.MustParseAddr("100.64.0.20")
	homeEffective := netip.MustParseAddr("100.127.0.20")
	// Both tailnets reuse the canonical address. Only the home route's
	// profile knows it, so the work route must answer with it untouched.
	engine := func() *struct {
		networkDialer
		functionQueryer
	} {
		return &struct {
			networkDialer
			functionQueryer
		}{functionQueryer: func(name string, typ dnsmessage.Type) ([]byte, error) {
			return upstreamAnswer(t, 0, name, typ, nil, canonical), nil
		}}
	}
	home, work := engine(), engine()
	var forwarders Forwarders
	defer forwarders.Close()
	cfg := LiveConfig{Routes: []Route{
		{Suffix: "home.example", ProfileID: "home", ProfileDNS: true, Addresses: map[netip.Addr]netip.Addr{canonical: homeEffective}},
		{Suffix: "work.example", ProfileID: "work", ProfileDNS: true},
	}}
	lookup := func(id string) ProfileDialer {
		if id == "home" {
			return home
		}
		return work
	}
	var installed LiveConfig
	if err := forwarders.Configure(t.Context(), cfg, lookup, func(c LiveConfig) error { installed = c; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, route := range installed.Routes {
		var f *Forwarder
		for _, candidate := range forwarders.current {
			if candidate.Resolver().Addr == route.Resolvers[0].Addr {
				f = candidate
			}
		}
		if f == nil {
			t.Fatalf("no forwarder for route %q", route.Suffix)
		}
		want := canonical
		if route.ProfileID == "home" {
			want = homeEffective
		}
		got, _ := resolvedAddrs(t, f, "app."+route.Suffix+".", dnsmessage.TypeA)
		if !slices.Equal(got, []netip.Addr{want}) {
			t.Errorf("route %q (profile %q) resolved to %v, want %v", route.Suffix, route.ProfileID, got, want)
		}
	}
}
