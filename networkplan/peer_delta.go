package networkplan

import (
	"cmp"
	"errors"
	"maps"
	"net/netip"

	"github.com/gaissmai/bart"
	"github.com/maisem/tailmix/effectiveip"
	"github.com/maisem/tailmix/hosttun"
	"github.com/maisem/tailmix/packetmap"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
)

// Persistent trie edits preserve the previous packet mapper for in-flight
// readers. Existing targets are compared, not reinserted or reassigned.
func updatePeerConfig(st state.State, statuses []tailmixprofile.Status, table packetmap.Table, before, after []effectiveip.Lease) (packetmap.Table, []hosttun.Route, error) {
	sources, err := profileSources(st, statuses)
	if err != nil {
		return packetmap.Table{}, nil, err
	}
	if !maps.Equal(sources, table.Sources) {
		table.Sources = sources
	}
	removed, added := leaseDiff(before, after)
	if len(removed)+len(added) != 0 {
		table.InboundPeers = maps.Clone(table.InboundPeers)
	}
	// Delete first so a replaced canonical address cannot conflict with itself.
	for _, lease := range removed {
		key := lease.NodeKey
		table.Destinations = table.Destinations.DeletePersist(netip.PrefixFrom(lease.EffectiveIP, lease.EffectiveIP.BitLen()))
		inbound := table.InboundPeers[key.ProfileID].DeletePersist(netip.PrefixFrom(key.CanonicalIP, key.CanonicalIP.BitLen()))
		if inbound.Size() == 0 {
			delete(table.InboundPeers, key.ProfileID)
		} else {
			table.InboundPeers[key.ProfileID] = inbound
		}
	}
	for _, lease := range added {
		key, effective := lease.NodeKey, lease.EffectiveIP
		prefix := netip.PrefixFrom(effective, effective.BitLen())
		destination := packetmap.Destination{ProfileID: key.ProfileID, CanonicalIP: key.CanonicalIP}
		if existing, ok := table.Destinations.Get(prefix); ok && existing != destination {
			return packetmap.Table{}, nil, errors.New("conflicting effective destinations")
		}
		table.Destinations = table.Destinations.InsertPersist(prefix, destination)
		inbound := table.InboundPeers[key.ProfileID]
		if inbound == nil {
			inbound = new(bart.Table[netip.Addr])
		}
		canonical := netip.PrefixFrom(key.CanonicalIP, key.CanonicalIP.BitLen())
		if existing, ok := inbound.Get(canonical); ok && existing != effective {
			return packetmap.Table{}, nil, errors.New("conflicting inbound effective addresses")
		}
		table.InboundPeers[key.ProfileID] = inbound.InsertPersist(canonical, effective)
	}
	routes := make([]hosttun.Route, 0, len(after))
	for _, lease := range after {
		key := lease.NodeKey
		source, ok := table.Sources[packetmap.SourceKey{ProfileID: key.ProfileID, IPv6: key.CanonicalIP.Is6()}]
		if !ok {
			return packetmap.Table{}, nil, errors.New("target has no matching self address")
		}
		routes = append(routes, hosttun.Route{Destination: netip.PrefixFrom(lease.EffectiveIP, lease.EffectiveIP.BitLen()), Source: source.HostIP})
	}
	return table, routes, nil
}

func leaseDiff(before, after []effectiveip.Lease) (removed, added []effectiveip.Lease) {
	for len(before)+len(after) > 0 {
		order := 0
		switch {
		case len(before) == 0:
			order = 1
		case len(after) == 0:
			order = -1
		default:
			order = compareLease(before[0], after[0])
		}
		if order == 0 && before[0].EffectiveIP != after[0].EffectiveIP {
			removed = append(removed, before[0])
			added = append(added, after[0])
		} else if order < 0 {
			removed = append(removed, before[0])
		} else if order > 0 {
			added = append(added, after[0])
		}
		if order <= 0 {
			before = skipLease(before)
		}
		if order >= 0 {
			after = skipLease(after)
		}
	}
	return removed, added
}

func skipLease(leases []effectiveip.Lease) []effectiveip.Lease {
	first := leases[0]
	i := 1
	for i < len(leases) && leases[i] == first {
		i++
	}
	return leases[i:]
}

// Active leases are grouped by family, then ordered by target key.
func compareLease(a, b effectiveip.Lease) int {
	av6, bv6 := a.NodeKey.CanonicalIP.Is6(), b.NodeKey.CanonicalIP.Is6()
	if av6 != bv6 {
		if av6 {
			return 1
		}
		return -1
	}
	if n := cmp.Compare(a.NodeKey.ProfileID, b.NodeKey.ProfileID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.NodeKey.NodeID, b.NodeKey.NodeID); n != 0 {
		return n
	}
	return a.NodeKey.CanonicalIP.Compare(b.NodeKey.CanonicalIP)
}
