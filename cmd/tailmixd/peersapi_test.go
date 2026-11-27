package main

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/maisem/tailmix/packetmap"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
)

type failedPeerStatusEngine struct{ lifecycleEngine }

func (e *failedPeerStatusEngine) Status(context.Context) (tailmixprofile.Status, error) {
	return e.status, errors.New("status unavailable")
}

func peerReadFixture() *supervisor {
	canonical := netip.MustParseAddr("100.64.0.2")
	s := &supervisor{
		cfg: daemonConfig{Mode: "tun"},
		st: state.State{Profiles: []state.Profile{
			{ID: "p_one", Name: "one"}, {ID: "p_two", Name: "two"},
		}},
		runtimes:     map[string]*managedProfile{},
		publishedTUN: packetmap.Table{Destinations: new(bart.Table[packetmap.Destination])},
	}
	for i, id := range []string{"p_one", "p_two"} {
		effective := netip.AddrFrom4([4]byte{100, 127, 0, byte(i + 2)})
		status := tailmixprofile.Status{ProfileID: id, Kind: "tailscale", BackendState: "Running",
			Peers: []tailmixprofile.PeerStatus{{
				NodeID: "same-node", TailscaleIPs: []netip.Addr{canonical},
				SSHHostKeys: []string{"ssh-ed25519 advertised-" + id},
			}}}
		s.runtimes[id] = &managedProfile{runtime: runtimeProfile{
			State: s.st.Profiles[i], Engine: &lifecycleEngine{status: status},
		}}
		s.st.Leases = append(s.st.Leases, state.EffectiveLease{
			ProfileID: id, NodeID: "same-node", CanonicalIP: canonical, EffectiveIP: effective,
		})
		s.publishedTUN.Destinations.Insert(netip.PrefixFrom(effective, 32),
			packetmap.Destination{ProfileID: id, CanonicalIP: canonical})
	}
	return s
}

func TestPeerReadUsesProfileScopedPublishedTargetsWithoutMutation(t *testing.T) {
	s := peerReadFixture()
	before := state.Clone(s.st)
	for i, id := range []string{"p_one", "p_two"} {
		got, err := s.PeerSSHTarget(context.Background(), id, "same-node")
		if err != nil {
			t.Fatal(err)
		}
		if got.ProfileID != id || got.NodeID != "same-node" ||
			got.Address != netip.AddrFrom4([4]byte{100, 127, 0, byte(i + 2)}) ||
			!reflect.DeepEqual(got.HostKeys, []string{"ssh-ed25519 advertised-" + id}) {
			t.Fatalf("unexpected target: %+v", got)
		}
		list, err := s.ListPeers(context.Background(), id)
		if err != nil || len(list.Peers) != 1 || !list.Peers[0].SupportsSSH ||
			list.Peers[0].EffectiveAddresses[0] != got.Address {
			t.Fatalf("unexpected peers: %+v, %v", list, err)
		}
		got.HostKeys[0] = "changed"
		again, err := s.PeerSSHTarget(context.Background(), id, "same-node")
		if err != nil || again.HostKeys[0] == "changed" {
			t.Fatal("target keys alias runtime status")
		}
	}
	if !reflect.DeepEqual(before, s.st) {
		t.Fatal("peer read mutated desired state or leases")
	}
}

func TestPeerReadFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*supervisor)
	}{
		{"disabled", func(s *supervisor) { s.st.Profiles[0].Disabled = true }},
		{"removed", func(s *supervisor) { s.st.Profiles[0].Removed = true }},
		{"unsupported", func(s *supervisor) { s.st.Profiles[0].Kind = state.ProfileKindWireGuard }},
		{"down", func(s *supervisor) { s.st.Down = true }},
		{"socks", func(s *supervisor) { s.cfg.Mode = "socks" }},
		{"failed-reconcile", func(s *supervisor) { s.reconcileErr = "failed" }},
		{"no-table", func(s *supervisor) { s.publishedTUN = packetmap.Table{} }},
		{"no-runtime", func(s *supervisor) { delete(s.runtimes, "p_one") }},
		{"failed-fresh-status", func(s *supervisor) {
			managed := s.runtimes["p_one"]
			status := managed.runtime.Engine.(*lifecycleEngine).status
			managed.status = status
			managed.runtime.Engine = &failedPeerStatusEngine{lifecycleEngine{status: status}}
		}},
		{"not-running", func(s *supervisor) {
			s.runtimes["p_one"].runtime.Engine.(*lifecycleEngine).status.BackendState = "NeedsLogin"
		}},
		{"departed-peer", func(s *supervisor) {
			s.runtimes["p_one"].runtime.Engine.(*lifecycleEngine).status.Peers = nil
		}},
		{"no-advertised-keys", func(s *supervisor) {
			s.runtimes["p_one"].runtime.Engine.(*lifecycleEngine).status.Peers[0].SSHHostKeys = nil
		}},
		{"no-lease", func(s *supervisor) { s.st.Leases = nil }},
		{"wrong-node-lease", func(s *supervisor) { s.st.Leases[0].NodeID = "other" }},
		{"wrong-profile-mapping", func(s *supervisor) {
			s.publishedTUN.Destinations.Insert(netip.MustParsePrefix("100.127.0.2/32"),
				packetmap.Destination{ProfileID: "p_two", CanonicalIP: netip.MustParseAddr("100.64.0.2")})
		}},
		{"wrong-canonical-mapping", func(s *supervisor) {
			s.publishedTUN.Destinations.Insert(netip.MustParsePrefix("100.127.0.2/32"),
				packetmap.Destination{ProfileID: "p_one", CanonicalIP: netip.MustParseAddr("100.64.0.3")})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := peerReadFixture()
			test.edit(s)
			if _, err := s.PeerSSHTarget(context.Background(), "p_one", "same-node"); err == nil {
				t.Fatal("unavailable target was returned")
			}
		})
	}
	for _, id := range []string{"", ".", "..", "a/b", "a%2fb", "a\nb", "a\\b", "a?b"} {
		s := peerReadFixture()
		if _, err := s.PeerSSHTarget(context.Background(), "p_one", id); err == nil {
			t.Fatalf("invalid node accepted: %q", id)
		}
		if _, err := s.ListPeers(context.Background(), id); err == nil {
			t.Fatalf("invalid profile accepted: %q", id)
		}
	}
}

func TestPeerReadUsesIPv6OnlyWhenItHasAnInstalledLease(t *testing.T) {
	s := peerReadFixture()
	canonical := netip.MustParseAddr("fd7a:115c:a1e0::2")
	effective := netip.MustParseAddr("fd6d:6e65:7400::2")
	peer := &s.runtimes["p_one"].runtime.Engine.(*lifecycleEngine).status.Peers[0]
	peer.TailscaleIPs = []netip.Addr{canonical}
	s.st.Leases = append(s.st.Leases, state.EffectiveLease{
		ProfileID: "p_one", NodeID: peer.NodeID, CanonicalIP: canonical, EffectiveIP: effective,
	})
	s.publishedTUN.Destinations.Insert(netip.PrefixFrom(effective, 128),
		packetmap.Destination{ProfileID: "p_one", CanonicalIP: canonical})
	got, err := s.PeerSSHTarget(context.Background(), "p_one", peer.NodeID)
	if err != nil || got.Address != effective {
		t.Fatalf("IPv6 target = %+v, %v", got, err)
	}
}
