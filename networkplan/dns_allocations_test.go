package networkplan

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	tailmixdns "github.com/maisem/tailmix/dns"
	"github.com/maisem/tailmix/effectiveip"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/routingpolicy"
	"github.com/maisem/tailmix/state"
)

// Split-DNS address rewrites come from the netmap of the route's own profile,
// including nodes without a MagicDNS name, and never from another tailnet that
// reuses the same canonical address.
func TestDNSLiveConfigSplitAddressesArePerProfile(t *testing.T) {
	st := state.State{SyntheticPool: "100.127.0.0/16", SyntheticPoolV6: "fd6d:6e65:7400::/64"}
	if err := EnsureHostIPs(&st); err != nil {
		t.Fatal(err)
	}
	shared := netip.MustParseAddr("100.65.0.1")
	unnamed := netip.MustParseAddr("100.65.0.2")
	homeEff, workEff := netip.MustParseAddr("100.127.0.10"), netip.MustParseAddr("100.127.0.11")
	workUnnamedEff := netip.MustParseAddr("100.127.0.12")
	statuses := []tailmixprofile.Status{
		{
			ProfileID: "home", MagicDNSSuffix: "home.test", SelfNodeID: "self", SelfDNSName: "me.home.test",
			SelfIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
			Peers:   []tailmixprofile.PeerStatus{{NodeID: "db", DNSName: "db.home.test", TailscaleIPs: []netip.Addr{shared}}},
		},
		{
			ProfileID: "work", MagicDNSSuffix: "work.test", SelfNodeID: "self", SelfDNSName: "me.work.test",
			SelfIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")},
			Peers: []tailmixprofile.PeerStatus{
				{NodeID: "db", DNSName: "db.work.test", TailscaleIPs: []netip.Addr{shared}},
				{NodeID: "nameless", TailscaleIPs: []netip.Addr{unnamed}},
			},
		},
	}
	leases := []effectiveip.Lease{
		{NodeKey: effectiveip.NodeKey{ProfileID: "home", NodeID: "db", CanonicalIP: shared}, EffectiveIP: homeEff},
		{NodeKey: effectiveip.NodeKey{ProfileID: "work", NodeID: "db", CanonicalIP: shared}, EffectiveIP: workEff},
		{NodeKey: effectiveip.NodeKey{ProfileID: "work", NodeID: "nameless", CanonicalIP: unnamed}, EffectiveIP: workUnnamedEff},
	}
	policy := routingpolicy.DNSPlan{Exact: []routingpolicy.DNSEntry{
		{Domain: "home-corp.example", ProfileID: "home", Active: true},
		{Domain: "work-corp.example", ProfileID: "work", Active: true},
	}}
	got, err := DNSLiveConfig(st, statuses, leases, policy)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[netip.Addr]netip.Addr{
		"home-corp.example": {shared: homeEff, netip.MustParseAddr("100.64.0.1"): st.NATIP},
		"work-corp.example": {shared: workEff, unnamed: workUnnamedEff, netip.MustParseAddr("100.64.0.2"): st.NATIP},
	}
	bound := 0
	for _, route := range got.Routes {
		if route.ProfileID == "" {
			continue
		}
		bound++
		if w, ok := want[route.Suffix]; !ok || !reflect.DeepEqual(route.Addresses, w) {
			t.Errorf("route %q (profile %q) addresses = %v, want %v", route.Suffix, route.ProfileID, route.Addresses, w)
		}
	}
	if bound != len(want) {
		t.Fatalf("profile routes = %+v, want %d routes", got.Routes, len(want))
	}
}

// A name outside any MagicDNS suffix is answered only when exactly one profile
// owns it, either alone or through an active exact DNS route.
func TestDNSLiveConfigSharedNames(t *testing.T) {
	st := state.State{SyntheticPool: "100.127.0.0/16", SyntheticPoolV6: "fd6d:6e65:7400::/64"}
	if err := EnsureHostIPs(&st); err != nil {
		t.Fatal(err)
	}
	peerV4, peerV6 := netip.MustParseAddr("100.65.0.1"), netip.MustParseAddr("fd7a::1")
	effectiveV4, effectiveV6 := netip.MustParseAddr("100.127.0.10"), netip.MustParseAddr("fd6d:6e65:7400::10")
	profileStatus := func(id, selfName string) tailmixprofile.Status {
		return tailmixprofile.Status{
			ProfileID: id, MagicDNSSuffix: "home.test", SelfNodeID: "self", SelfDNSName: selfName,
			SelfIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
			Peers:   []tailmixprofile.PeerStatus{{NodeID: "db", DNSName: "DB.shared.test.", TailscaleIPs: []netip.Addr{peerV4, peerV6}}},
		}
	}
	profileLeases := func(id string) []effectiveip.Lease {
		return []effectiveip.Lease{
			{NodeKey: effectiveip.NodeKey{ProfileID: id, NodeID: "db", CanonicalIP: peerV4}, EffectiveIP: effectiveV4},
			{NodeKey: effectiveip.NodeKey{ProfileID: id, NodeID: "db", CanonicalIP: peerV6}, EffectiveIP: effectiveV6},
		}
	}
	// The peer and self share one name; addresses within one profile do not conflict.
	home := profileStatus("home", "db.shared.test")
	work := profileStatus("work", "")
	homeRecords := []tailmixdns.Record{
		{ProfileID: "home", Name: "DB.shared.test.", EffectiveIP: effectiveV4},
		{ProfileID: "home", Name: "DB.shared.test.", EffectiveIP: effectiveV6},
		{ProfileID: "home", Name: "db.shared.test", EffectiveIP: st.NATIP},
	}
	homeAddresses := map[netip.Addr]netip.Addr{peerV4: effectiveV4, peerV6: effectiveV6, netip.MustParseAddr("100.64.0.1"): st.NATIP}
	homeOwnsShared := []tailmixdns.Route{{Suffix: "shared.test", ProfileID: "home", Addresses: homeAddresses}}
	for _, test := range []struct {
		name        string
		statuses    []tailmixprofile.Status
		leases      []effectiveip.Lease
		policy      routingpolicy.DNSPlan
		wantRecords []tailmixdns.Record
		wantRoutes  []tailmixdns.Route
	}{
		{
			name:     "one owner",
			statuses: []tailmixprofile.Status{home}, leases: profileLeases("home"),
			wantRecords: homeRecords,
			wantRoutes:  []tailmixdns.Route{{Suffix: "db.shared.test"}},
		},
		{
			name:     "ambiguous across profiles",
			statuses: []tailmixprofile.Status{home, work}, leases: append(profileLeases("home"), profileLeases("work")...),
		},
		{
			name:     "explicit owner",
			statuses: []tailmixprofile.Status{home, work}, leases: append(profileLeases("home"), profileLeases("work")...),
			policy:      routingpolicy.DNSPlan{Exact: []routingpolicy.DNSEntry{{Domain: "shared.test", ProfileID: "home", Active: true}}},
			wantRecords: homeRecords,
			wantRoutes:  homeOwnsShared,
		},
		{
			name:     "inactive owner",
			statuses: []tailmixprofile.Status{home}, leases: profileLeases("home"),
			policy:     routingpolicy.DNSPlan{Exact: []routingpolicy.DNSEntry{{Domain: "shared.test", ProfileID: "home"}}},
			wantRoutes: homeOwnsShared,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := DNSLiveConfig(st, test.statuses, test.leases, test.policy)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Records, test.wantRecords) {
				t.Errorf("records = %+v\nwant %+v", got.Records, test.wantRecords)
			}
			if (len(got.Routes) != 0 || len(test.wantRoutes) != 0) && !reflect.DeepEqual(got.Routes, test.wantRoutes) {
				t.Errorf("routes = %+v\nwant %+v", got.Routes, test.wantRoutes)
			}
		})
	}
}
