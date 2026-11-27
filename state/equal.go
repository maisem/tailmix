package state

import (
	"slices"
)

// Equal reports whether s and other contain the same persisted state.
func (s State) Equal(other State) bool {
	return s.Down == other.Down && s.SyntheticPool == other.SyntheticPool && s.SyntheticPoolV6 == other.SyntheticPoolV6 &&
		s.NATIP == other.NATIP && s.NATIPv6 == other.NATIPv6 && s.DNSIP == other.DNSIP && s.Updates == other.Updates &&
		equalExit(s.ExitNode, other.ExitNode) && slices.EqualFunc(s.Profiles, other.Profiles, equalProfile) &&
		slices.Equal(s.Leases, other.Leases) && slices.Equal(s.IPRouteBindings, other.IPRouteBindings) &&
		slices.Equal(s.DNSRouteBindings, other.DNSRouteBindings) && slices.Equal(s.SearchDomains, other.SearchDomains) &&
		slices.Equal(s.Operators, other.Operators)
}

func equalExit(a, b *ExitNode) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalProfile(a, b Profile) bool {
	wireguardEqual := a.WireGuard == b.WireGuard
	if a.WireGuard != nil && b.WireGuard != nil {
		wireguardEqual = a.WireGuard.Equal(*b.WireGuard)
	}
	a.WireGuard, b.WireGuard = nil, nil
	return a == b && wireguardEqual
}
