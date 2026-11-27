package state

import (
	"testing"

	"github.com/maisem/tailmix/wireguardcfg"
)

func TestCloneIsolation(t *testing.T) {
	original := State{
		Profiles: []Profile{{Name: "original", WireGuard: &wireguardcfg.Config{
			Peers:        []wireguardcfg.Peer{{Name: "peer"}},
			PacketFilter: wireguardcfg.PacketFilter{Grants: []wireguardcfg.Grant{{Src: []string{"*"}}}},
		}}},
		Leases:           []EffectiveLease{{NodeID: "original"}},
		IPRouteBindings:  []IPRouteBinding{{ProfileID: "original"}},
		DNSRouteBindings: []DNSRouteBinding{{ProfileID: "original"}},
		SearchDomains:    []string{"example.test"},
		ExitNode:         &ExitNode{ProfileID: "original"},
	}
	clone := Clone(original)
	clone.Profiles[0].Name = "changed"
	clone.Profiles[0].WireGuard.Peers[0].Name = "changed"
	clone.Profiles[0].WireGuard.PacketFilter.Grants[0].Src[0] = "changed"
	clone.Leases[0].NodeID = "changed"
	clone.IPRouteBindings[0].ProfileID = "changed"
	clone.DNSRouteBindings[0].ProfileID = "changed"
	clone.SearchDomains[0] = "changed"
	clone.ExitNode.ProfileID = "changed"
	if original.Profiles[0].Name != "original" ||
		original.Profiles[0].WireGuard.Peers[0].Name != "peer" ||
		original.Profiles[0].WireGuard.PacketFilter.Grants[0].Src[0] != "*" ||
		original.Leases[0].NodeID != "original" ||
		original.IPRouteBindings[0].ProfileID != "original" ||
		original.DNSRouteBindings[0].ProfileID != "original" ||
		original.SearchDomains[0] != "example.test" ||
		original.ExitNode.ProfileID != "original" {
		t.Fatal("clone mutation changed original state")
	}
	if Clone(State{Profiles: []Profile{{}}}).Profiles[0].WireGuard != nil {
		t.Fatal("clone populated an absent WireGuard configuration")
	}
}
