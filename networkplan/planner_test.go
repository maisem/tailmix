package networkplan

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/maisem/tailmix/hosttun"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
	"tailscale.com/types/dnstype"
)

func TestPlannerMatchesBuild(t *testing.T) {
	st, statuses := planUpdateFixture(t, 32)
	var planner Planner
	steps := []struct {
		name   string
		change func()
	}{
		{"initial", func() {}},
		{"online", func() { statuses[0].Peers[0].Online = false }},
		{"counters", func() { statuses[0].Peers[0].RxBytes++ }},
		{"shields", func() { statuses[0].ShieldsUp = true }},
		{"rename", func() { statuses[0].Peers[0].DNSName = "renamed.home.test" }},
		{"address", func() { statuses[0].Peers[0].TailscaleIPs[0] = netip.MustParseAddr("100.67.0.1") }},
		{"remove", func() { statuses[0].Peers = statuses[0].Peers[1:] }},
		{"service", func() {
			statuses[0].Services = []tailmixprofile.ServiceStatus{{Name: "svc:test", DNSName: "service.home.test", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.68.0.1")}}}
		}},
		{"service-name", func() { statuses[0].Services[0].DNSName = "other.home.test" }},
		{"self-name", func() { statuses[0].SelfDNSName = "renamed-self.home.test" }},
		{"self-address", func() { statuses[0].SelfIPs[0] = netip.MustParseAddr("100.64.9.1") }},
		{"routes", func() {
			statuses[0].AvailableRoutes = []tailmixprofile.RouteStatus{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), PrimaryRouter: "router"}}
		}},
		{"suffix", func() { statuses[0].MagicDNSSuffix = "new.home.test" }},
		{"dns", func() {
			statuses[0].DNSRoutes = []tailmixprofile.DNSRouteStatus{{Domain: "corp.test", Source: "split", Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53"}}}}
		}},
		{"resolver", func() { statuses[0].DNSRoutes[0].Resolvers[0].Addr = "192.0.2.54" }},
		{"bootstrap", func() {
			statuses[0].DNSRoutes[0].Resolvers[0].BootstrapResolution = []netip.Addr{netip.MustParseAddr("192.0.2.55")}
		}},
		{"search", func() { statuses[0].SearchDomains = []string{"corp.test"} }},
		{"exit", func() {
			st.ExitNode = &state.ExitNode{ProfileID: "home", NodeID: statuses[0].Peers[0].NodeID}
			statuses[0].ExitNodeID = st.ExitNode.NodeID
		}},
		{"exit-unavailable", func() { statuses[0].ExitNodeID = "" }},
		{"profile-down", func() { statuses[0].BackendState = "Stopped" }},
		{"profile-up", func() { statuses[0].BackendState = "Running" }},
		{"policy", func() { st.DNSRouteBindings = []state.DNSRouteBinding{{Domain: "corp.test", ProfileID: "home"}} }},
		{"profile-order", func() { slices.Reverse(statuses) }},
		{"profile-remove", func() { statuses = statuses[:1] }},
	}
	var retained, expected []Plan
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			step.change()
			want, err := build(state.Clone(st), cloneTestStatuses(t, statuses))
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := planner.Update(st, statuses)
			if err != nil {
				t.Fatal(err)
			}
			assertSamePlan(t, got, want)
			retained, expected = append(retained, got), append(expected, want)
			st = state.Clone(got.State)
			_, changes, err := planner.Update(st, statuses)
			if err != nil || changes != (Changes{}) {
				t.Fatalf("repeated update: changes=%+v err=%v", changes, err)
			}
		})
	}
	// Callers may still hold earlier plans; later updates must not mutate them.
	for i := range retained {
		assertSamePlan(t, retained[i], expected[i])
	}
}

func TestPlannerReportsOnlyChangedOutputs(t *testing.T) {
	st, statuses := planUpdateFixture(t, 8)
	var p Planner
	before, _, err := p.Update(st, statuses)
	if err != nil {
		t.Fatal(err)
	}
	st = state.Clone(before.State)
	for _, step := range []struct {
		name   string
		change func(*tailmixprofile.Status)
		want   Changes
	}{
		{"liveness and counters", func(s *tailmixprofile.Status) { s.Peers[0].Online = false; s.Peers[0].RxBytes++ }, Changes{}},
		{"peer rename", func(s *tailmixprofile.Status) { s.Peers[0].DNSName = "renamed.home.test" }, Changes{DNS: true}},
		{"advertised route", func(s *tailmixprofile.Status) {
			s.AvailableRoutes = []tailmixprofile.RouteStatus{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), PrimaryRouter: "router"}}
		}, Changes{Mapping: true}},
		{"new peer", func(s *tailmixprofile.Status) {
			s.Peers = append(s.Peers, tailmixprofile.PeerStatus{NodeID: "extra", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.70.0.1")}})
		}, Changes{State: true, Mapping: true, DNS: true}},
	} {
		// Fresh storage each time, as each engine Status call returns.
		statuses = cloneTestStatuses(t, statuses)
		step.change(&statuses[0])
		got, changes, err := p.Update(st, statuses)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if changes != step.want {
			t.Fatalf("%s: changes=%+v, want %+v", step.name, changes, step.want)
		}
		st = state.Clone(got.State)
	}
}

func TestPlannerFailedUpdateLeavesNoTrace(t *testing.T) {
	st, statuses := planUpdateFixture(t, 8)
	var p Planner
	before, _, err := p.Update(st, statuses)
	if err != nil {
		t.Fatal(err)
	}
	st = state.Clone(before.State)
	good := cloneTestStatuses(t, statuses)
	newPeerIP := netip.MustParseAddr("100.70.0.1")
	statuses[0].Peers = append(statuses[0].Peers, tailmixprofile.PeerStatus{NodeID: "failed", TailscaleIPs: []netip.Addr{newPeerIP}})
	statuses[0].SelfIPs = nil
	for range 2 {
		if _, _, err := p.Update(st, statuses); err == nil {
			t.Fatal("missing self addresses accepted")
		}
	}
	// The failed snapshot was not acknowledged, so the last good one is current.
	after, changes, err := p.Update(st, good)
	if err != nil || changes != (Changes{}) {
		t.Fatalf("recovery: changes=%+v err=%v", changes, err)
	}
	assertSamePlan(t, after, before)
	// The failed peer must not keep the address it was tentatively assigned.
	good[0].Peers = append(good[0].Peers, tailmixprofile.PeerStatus{NodeID: "accepted", TailscaleIPs: []netip.Addr{newPeerIP}})
	got, _, err := p.Update(st, good)
	if err != nil {
		t.Fatal(err)
	}
	want, err := build(state.Clone(st), cloneTestStatuses(t, good))
	if err != nil {
		t.Fatal(err)
	}
	assertSamePlan(t, got, want)
}

func assertSamePlan(t *testing.T, a, b Plan) {
	t.Helper()
	if !a.State.Equal(b.State) {
		t.Fatal("persisted state differs from full build")
	}
	if !reflect.DeepEqual(a.ActiveLeases, b.ActiveLeases) {
		t.Fatal("active leases differ from full build")
	}
	if !reflect.DeepEqual(a.IPPolicy, b.IPPolicy) {
		t.Fatal("IP policy differs from full build")
	}
	if !reflect.DeepEqual(a.DNSPolicy, b.DNSPolicy) {
		t.Fatal("DNS policy differs from full build")
	}
	if !reflect.DeepEqual(a.DNSConfig, b.DNSConfig) {
		t.Fatal("DNS configuration differs from full build")
	}
	if !slices.Equal(a.HostConfig.LocalAddrs, b.HostConfig.LocalAddrs) ||
		!maps.Equal(routeSet(a.HostConfig.Routes), routeSet(b.HostConfig.Routes)) {
		t.Fatal("host configuration differs from full build")
	}
	if !a.Table.Destinations.Equal(b.Table.Destinations) || !a.Table.ExactRoutes.Equal(b.Table.ExactRoutes) ||
		!a.Table.ImportedRoutes.Equal(b.Table.ImportedRoutes) || !a.Table.ExitRoutes.Equal(b.Table.ExitRoutes) ||
		!maps.Equal(a.Table.Sources, b.Table.Sources) ||
		!maps.EqualFunc(a.Table.InboundPeers, b.Table.InboundPeers, (*bart.Table[netip.Addr]).Equal) {
		t.Fatal("packet mappings differ from full build")
	}
}

func routeSet(routes []hosttun.Route) map[hosttun.Route]bool {
	out := make(map[hosttun.Route]bool, len(routes))
	for _, route := range routes {
		out[route] = true
	}
	return out
}

func TestPlannerRetainsMappingsAcrossMembershipChanges(t *testing.T) {
	st, statuses := planUpdateFixture(t, 8)
	var p Planner
	before, _, err := p.Update(st, statuses)
	if err != nil {
		t.Fatal(err)
	}
	st = state.Clone(before.State)
	original := cloneTestStatuses(t, statuses)
	statuses[0].Peers = append(statuses[0].Peers, tailmixprofile.PeerStatus{
		NodeID: "extra", DNSName: "extra.home.test", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.70.0.1"), netip.MustParseAddr("fd7a::ffff")},
	})
	added, _, err := p.Update(st, statuses)
	if err != nil {
		t.Fatal(err)
	}
	want, err := build(st, statuses)
	if err != nil {
		t.Fatal(err)
	}
	assertSamePlan(t, added, want)
	removed, changes, err := p.Update(state.Clone(added.State), original)
	if err != nil {
		t.Fatal(err)
	}
	if changes.State {
		t.Fatal("peer removal rewrote persisted leases")
	}
	readded, changes, err := p.Update(state.Clone(removed.State), statuses)
	if err != nil {
		t.Fatal(err)
	}
	if changes.State {
		t.Fatal("returning peer was assigned new leases")
	}
	assertSamePlan(t, readded, added)
	wantBefore, err := build(st, original)
	if err != nil {
		t.Fatal(err)
	}
	assertSamePlan(t, before, wantBefore)
}

func TestPlannerOwnsStateAndResolverInputs(t *testing.T) {
	st, statuses := planUpdateFixture(t, 8)
	st.ExitNode = &state.ExitNode{ProfileID: statuses[0].ProfileID, NodeID: statuses[0].Peers[0].NodeID}
	statuses[0].DNSRoutes = []tailmixprofile.DNSRouteStatus{{Domain: "corp.test", Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.53", BootstrapResolution: []netip.Addr{netip.MustParseAddr("192.0.2.54")}}}}}
	want, err := build(state.Clone(st), cloneTestStatuses(t, statuses))
	if err != nil {
		t.Fatal(err)
	}
	var p Planner
	before, _, err := p.Update(st, statuses)
	if err != nil {
		t.Fatal(err)
	}
	st.ExitNode.NodeID = "changed"
	st.Profiles[0].Name = "renamed"
	statuses[0].DNSRoutes[0].Resolvers[0].Addr = "192.0.2.55"
	statuses[0].DNSRoutes[0].Resolvers[0].BootstrapResolution[0] = netip.MustParseAddr("192.0.2.56")
	assertSamePlan(t, before, want)
	if _, _, err := p.Update(st, statuses); err != nil {
		t.Fatal(err)
	}
	assertSamePlan(t, before, want)
}

func cloneTestStatuses(t *testing.T, statuses []tailmixprofile.Status) []tailmixprofile.Status {
	t.Helper()
	encoded, err := json.Marshal(statuses)
	if err != nil {
		t.Fatal(err)
	}
	var copy []tailmixprofile.Status
	if err := json.Unmarshal(encoded, &copy); err != nil {
		t.Fatal(err)
	}
	return copy
}

func planUpdateFixture(tb testing.TB, count int) (state.State, []tailmixprofile.Status) {
	tb.Helper()
	st := state.State{}
	if err := ConfigureSyntheticPools(&st, "", ""); err != nil {
		tb.Fatal(err)
	}
	var statuses []tailmixprofile.Status
	for j, id := range []string{"home", "work"} {
		st.Profiles = append(st.Profiles, state.Profile{ID: id, Name: id, Kind: state.ProfileKindTailscale, AcceptAllRoutes: true})
		ps := tailmixprofile.Status{ProfileID: id, BackendState: "Running", MagicDNSSuffix: id + ".test", SelfNodeID: "self", SelfDNSName: "self." + id + ".test", SelfIPs: []netip.Addr{netip.AddrFrom4([4]byte{100, 64, byte(j), 1}), netip.MustParseAddr(fmt.Sprintf("fd7a:1::%x", j+1))}}
		for i := range count / 2 {
			ps.Peers = append(ps.Peers, tailmixprofile.PeerStatus{
				NodeID: fmt.Sprintf("peer-%04d", i), DNSName: fmt.Sprintf("peer-%04d.%s.test", i, id), Online: true,
				TailscaleIPs: []netip.Addr{netip.AddrFrom4([4]byte{100, 65, byte(i >> 8), byte(i)}), netip.MustParseAddr(fmt.Sprintf("fd7a::%x", i+1))},
			})
		}
		ps.PeerCount = len(ps.Peers)
		statuses = append(statuses, ps)
	}
	return st, statuses
}
