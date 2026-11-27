package state

import (
	"testing"

	"github.com/maisem/tailmix/wireguardcfg"
)

// Planners compare desired state by value: clones must compare equal, and a
// change behind a pointer must not.
func TestStateEqualityFollowsPointers(t *testing.T) {
	a := State{
		ExitNode: &ExitNode{NodeID: "before"},
		Profiles: []Profile{{WireGuard: &wireguardcfg.Config{Peers: []wireguardcfg.Peer{{Endpoint: "before"}}}}},
	}
	b := Clone(a)
	if !a.Equal(b) {
		t.Fatal("cloned state compared unequal")
	}
	b.Profiles[0].WireGuard.Peers[0].Endpoint = "after"
	if a.Equal(b) {
		t.Fatal("WireGuard mutation compared equal")
	}
	b = Clone(a)
	b.ExitNode.NodeID = "after"
	if a.Equal(b) {
		t.Fatal("exit node mutation compared equal")
	}
}
