package state

// Clone returns an independent copy for preparing a desired-state mutation.
// The result shares no slices, maps or pointers with st.
func Clone(st State) State {
	st.Profiles = append([]Profile(nil), st.Profiles...)
	for i := range st.Profiles {
		if st.Profiles[i].WireGuard != nil {
			cfg := st.Profiles[i].WireGuard.Clone()
			st.Profiles[i].WireGuard = &cfg
		}
	}
	st.Leases = append([]EffectiveLease(nil), st.Leases...)
	st.IPRouteBindings = append([]IPRouteBinding(nil), st.IPRouteBindings...)
	st.DNSRouteBindings = append([]DNSRouteBinding(nil), st.DNSRouteBindings...)
	st.SearchDomains = append([]string(nil), st.SearchDomains...)
	st.Operators = append([]string(nil), st.Operators...)
	if st.ExitNode != nil {
		exitNode := *st.ExitNode
		st.ExitNode = &exitNode
	}
	return st
}

// ValidProfileName reports whether a name can identify a profile on any host.
func ValidProfileName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			(i > 0 && (r == '-' || r == '_' || r == '.')) {
			continue
		}
		return false
	}
	return true
}
