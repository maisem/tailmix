package profile

import (
	"net/netip"
	"reflect"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
)

func TestTSNetStatusProjectsInProcessSnapshot(t *testing.T) {
	selfIP := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.2")
	route := netip.MustParsePrefix("192.0.2.0/24")
	primary := views.SliceOf([]netip.Prefix{route, netip.MustParsePrefix("0.0.0.0/0")})
	peer := &ipnstate.PeerStatus{
		ID: "peer", HostName: "router", DNSName: "router.home.test.",
		TailscaleIPs: []netip.Addr{peerIP}, Online: true, ExitNode: true,
		ExitNodeOption: true, PrimaryRoutes: &primary,
		Location: &tailcfg.Location{Country: "Canada", CountryCode: "CA"},
	}
	st := &ipnstate.Status{
		BackendState: "Running", AuthURL: "https://login.example.test/",
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "home.test"},
		TailscaleIPs:   []netip.Addr{selfIP},
		Self:           &ipnstate.PeerStatus{ID: "self", DNSName: "self.home.test."},
		Peer:           map[key.NodePublic]*ipnstate.PeerStatus{{}: peer},
	}
	resolver := &dnstype.Resolver{Addr: "192.0.2.53", BootstrapResolution: []netip.Addr{netip.MustParseAddr("192.0.2.54")}}
	nm := &netmap.NetworkMap{DNS: tailcfg.DNSConfig{
		Proxied: true, Routes: map[string][]*dnstype.Resolver{"home.test.": nil, "corp.test.": {resolver}},
		Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.55"}},
		Domains:   []string{"corp.test.", "corp.test", "."},
	}}
	prefs := (&ipn.Prefs{ShieldsUp: true, RouteAll: true, ExitNodeID: "peer"}).View()
	got := projectTSNetStatus(TSNetConfig{ProfileID: "home", Alias: "Home", MagicDNSSuffix: "old.test"}, st, prefs, nm)
	want := Status{
		ProfileID: "home", Alias: "Home", Kind: "tailscale", MagicDNSSuffix: "home.test",
		BackendState: "Running", AuthURL: st.AuthURL,
		SelfNodeID: "self", SelfDNSName: "self.home.test", SelfIPs: []netip.Addr{selfIP},
		Peers:    []PeerStatus{{NodeID: "peer", DNSName: "router.home.test", TailscaleIPs: []netip.Addr{peerIP}, Online: true, ExitNode: true, ExitNodeOption: true, Location: &PeerLocation{Country: "Canada", CountryCode: "CA"}}},
		Services: []ServiceStatus{}, PeerCount: 1, ShieldsUp: true, RouteAll: true, ExitNodeID: "peer",
		AvailableRoutes: []RouteStatus{{Prefix: route, PrimaryRouter: "router"}},
		DNSRoutes: []DNSRouteStatus{
			{Domain: ".", Source: "default", Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.55"}}},
			{Domain: "corp.test", Source: "split-dns", Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53", BootstrapResolution: []netip.Addr{netip.MustParseAddr("192.0.2.54")}}}},
			{Domain: "home.test", Source: "magicdns"},
		},
		SearchDomains: []string{"corp.test"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("projected status:\n%+v\nwant:\n%+v", got, want)
	}
	st.TailscaleIPs[0] = netip.Addr{}
	peer.TailscaleIPs[0] = netip.Addr{}
	peer.Location.Country = "changed"
	resolver.BootstrapResolution[0] = netip.Addr{}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("projected status aliases mutable backend data")
	}
}
