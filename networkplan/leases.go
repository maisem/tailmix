package networkplan

import (
	"cmp"
	"errors"
	"maps"
	"net/netip"
	"slices"

	"github.com/maisem/tailmix/effectiveip"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
)

// Retain allocator ownership, including absent peers, for the lifetime of the
// desired pool configuration. Only previously unseen targets need assignment.
type leaseCache struct {
	known map[effectiveip.NodeKey]netip.Addr
	alloc [2]*effectiveip.Allocator
}

func newLeaseCache(st state.State) (*leaseCache, error) {
	cache := &leaseCache{known: make(map[effectiveip.NodeKey]netip.Addr, len(st.Leases))}
	for i, raw := range []string{st.SyntheticPool, st.SyntheticPoolV6} {
		pool, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, err
		}
		reserved := []netip.Addr{st.NATIP, st.DNSIP}
		if i == 1 {
			reserved = []netip.Addr{st.NATIPv6}
		}
		var existing []effectiveip.Lease
		for _, lease := range LeasesFromState(st.Leases) {
			if !pool.Contains(lease.EffectiveIP) || slices.Contains(reserved, lease.EffectiveIP) {
				continue
			}
			existing = append(existing, lease)
			cache.known[lease.NodeKey] = lease.EffectiveIP
		}
		cache.alloc[i] = effectiveip.NewAllocator(pool, existing, reserved...)
	}
	return cache, nil
}

func (c *leaseCache) update(st state.State, statuses []tailmixprofile.Status) ([]effectiveip.Lease, []state.EffectiveLease, error) {
	for _, status := range statuses {
		for _, peer := range status.Peers {
			if peer.NodeID == "" && len(peer.TailscaleIPs) != 0 {
				return nil, nil, errors.New("peer has no node identity")
			}
		}
		for _, service := range status.Services {
			if service.Name == "" && len(service.TailscaleIPs) != 0 {
				return nil, nil, errors.New("service has no identity")
			}
		}
	}
	nodes := LeaseTargets(statuses)
	active := make([]effectiveip.Lease, 0, len(nodes))
	persisted := st.Leases
	copied := false
	for family, allocator := range c.alloc {
		var added []effectiveip.Node
		for _, node := range nodes {
			if node.CanonicalIP.Is6() != (family == 1) {
				continue
			}
			if _, exists := c.known[effectiveip.NodeKey(node)]; !exists && (len(added) == 0 || added[len(added)-1] != node) {
				added = append(added, node)
			}
		}
		if len(added) != 0 {
			plan, err := allocator.Assign(added)
			if err != nil {
				return nil, nil, err
			}
			if !copied {
				persisted = slices.Clone(persisted)
				copied = true
			}
			for _, lease := range plan.Leases {
				c.known[lease.NodeKey] = lease.EffectiveIP
				next := state.EffectiveLease{ProfileID: lease.NodeKey.ProfileID, NodeID: lease.NodeKey.NodeID, CanonicalIP: lease.NodeKey.CanonicalIP, EffectiveIP: lease.EffectiveIP}
				i, exists := slices.BinarySearchFunc(st.Leases, next, compareStateLease)
				if exists {
					persisted[i] = next
				} else {
					persisted = append(persisted, next)
				}
			}
		}
		for _, node := range nodes {
			if node.CanonicalIP.Is6() == (family == 1) {
				key := effectiveip.NodeKey(node)
				active = append(active, effectiveip.Lease{NodeKey: key, EffectiveIP: c.known[key]})
			}
		}
	}
	if copied {
		slices.SortFunc(persisted, compareStateLease)
	}
	return active, persisted, nil
}

// normalizeLeases returns the valid leases sorted by target, keeping the last
// lease recorded for each target, as leaseCache.update requires.
func normalizeLeases(leases []state.EffectiveLease) []state.EffectiveLease {
	byKey := make(map[effectiveip.NodeKey]effectiveip.Lease, len(leases))
	for _, lease := range LeasesFromState(leases) {
		byKey[lease.NodeKey] = lease
	}
	out := LeasesToState(slices.Collect(maps.Values(byKey)))
	slices.SortFunc(out, compareStateLease)
	return out
}

func compareStateLease(a, b state.EffectiveLease) int {
	if n := cmp.Compare(a.ProfileID, b.ProfileID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.NodeID, b.NodeID); n != 0 {
		return n
	}
	return a.CanonicalIP.Compare(b.CanonicalIP)
}
