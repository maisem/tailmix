package networkplan

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/gaissmai/bart"
	tailmixdns "github.com/maisem/tailmix/dns"
	"github.com/maisem/tailmix/effectiveip"
	"github.com/maisem/tailmix/hosttun"
	"github.com/maisem/tailmix/packetmap"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/routingpolicy"
	"github.com/maisem/tailmix/state"
	"tailscale.com/net/tsaddr"
)

const (
	// DefaultSyntheticPool is the default IPv4 pool for effective addresses.
	DefaultSyntheticPool = "100.127.0.0/16"
	// DefaultSyntheticPoolV6 is the default IPv6 pool for effective addresses.
	DefaultSyntheticPoolV6 = "fd6d:6e65:7400::/56"
)

func ConfigureSyntheticPools(st *state.State, ipv4Override, ipv6Override string) error {
	type familyConfig struct {
		name         string
		override     string
		current      *string
		nat          *netip.Addr
		defaultValue string
		ipv6         bool
	}
	for _, family := range []familyConfig{
		{name: "IPv4", override: ipv4Override, current: &st.SyntheticPool, nat: &st.NATIP, defaultValue: DefaultSyntheticPool},
		{name: "IPv6", override: ipv6Override, current: &st.SyntheticPoolV6, nat: &st.NATIPv6, defaultValue: DefaultSyntheticPoolV6, ipv6: true},
	} {
		oldValue := *family.current
		selected := strings.TrimSpace(family.override)
		if selected == "" {
			selected = oldValue
		}
		if selected == "" {
			selected = family.defaultValue
		}
		normalized, err := NormalizeSyntheticPool(family.name, selected, family.ipv6)
		if err != nil {
			return err
		}

		oldNormalized := ""
		if oldValue != "" {
			if oldPool, err := NormalizeSyntheticPool(family.name, oldValue, family.ipv6); err == nil {
				oldNormalized = oldPool
			}
		}
		if strings.TrimSpace(family.override) != "" && oldNormalized != normalized {
			st.Leases = discardSyntheticLeases(st.Leases, family.ipv6)
			*family.nat = netip.Addr{}
			if !family.ipv6 {
				st.DNSIP = netip.Addr{}
			}
		}
		*family.current = normalized
	}
	return nil
}

func NormalizeSyntheticPool(name, raw string, ipv6 bool) (string, error) {
	pool, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("parse effective %s pool %q: %w", name, raw, err)
	}
	if pool.Addr().Is4In6() || pool.Addr().Is6() != ipv6 {
		return "", fmt.Errorf("effective %s pool has wrong address family: %v", name, pool)
	}
	pool = pool.Masked()
	if !pool.Addr().IsGlobalUnicast() {
		return "", fmt.Errorf("effective %s pool must contain unicast addresses: %v", name, pool)
	}
	if !ipv6 && pool.Contains(tailmixdns.ServiceIP()) {
		return "", fmt.Errorf("effective IPv4 pool %v contains MagicDNS service address %v", pool, tailmixdns.ServiceIP())
	}
	return pool.String(), nil
}

func discardSyntheticLeases(leases []state.EffectiveLease, ipv6 bool) []state.EffectiveLease {
	out := make([]state.EffectiveLease, 0, len(leases))
	for _, lease := range leases {
		if lease.EffectiveIP.IsValid() && lease.EffectiveIP.Is6() == ipv6 {
			continue
		}
		out = append(out, lease)
	}
	return out
}

func EnsureHostIPs(st *state.State) error {
	used := make(map[netip.Addr]bool, len(st.Leases)+3)
	for _, lease := range st.Leases {
		if lease.EffectiveIP.IsValid() {
			used[lease.EffectiveIP] = true
		}
	}
	for _, family := range []struct {
		name    string
		poolRaw string
		current *netip.Addr
		ipv6    bool
	}{
		{name: "IPv4", poolRaw: st.SyntheticPool, current: &st.NATIP},
		{name: "IPv6", poolRaw: st.SyntheticPoolV6, current: &st.NATIPv6, ipv6: true},
	} {
		pool, err := netip.ParsePrefix(family.poolRaw)
		if err != nil {
			return fmt.Errorf("parse effective %s pool %q: %w", family.name, family.poolRaw, err)
		}
		pool = pool.Masked()
		if validReservedIP(*family.current, pool, family.ipv6, used) {
			used[*family.current] = true
			continue
		}
		*family.current = firstFreePoolIP(pool, used)
		if !family.current.IsValid() {
			return fmt.Errorf("effective %s pool %v has no free address for the host NAT", family.name, pool)
		}
		used[*family.current] = true
	}

	pool, err := netip.ParsePrefix(st.SyntheticPool)
	if err != nil {
		return fmt.Errorf("parse effective IPv4 pool %q: %w", st.SyntheticPool, err)
	}
	pool = pool.Masked()
	if validReservedIP(st.DNSIP, pool, false, used) {
		return nil
	}
	st.DNSIP = netip.Addr{}
	preferred := poolIPAtOffset(pool, 53)
	if preferred.IsValid() && !used[preferred] {
		st.DNSIP = preferred
	} else {
		st.DNSIP = firstFreePoolIP(pool, used)
	}
	if !st.DNSIP.IsValid() {
		return fmt.Errorf("effective IPv4 pool %v has no free address for MagicDNS", pool)
	}
	return nil
}

func validReservedIP(ip netip.Addr, pool netip.Prefix, ipv6 bool, used map[netip.Addr]bool) bool {
	return ip.IsValid() && ip != pool.Addr() && ip.Is6() == ipv6 && pool.Contains(ip) && !used[ip]
}

func firstFreePoolIP(pool netip.Prefix, used map[netip.Addr]bool) netip.Addr {
	for ip := pool.Addr().Next(); pool.Contains(ip); ip = ip.Next() {
		if !ip.IsValid() {
			break
		}
		if !used[ip] && ip != tailmixdns.ServiceIP() {
			return ip
		}
	}
	return netip.Addr{}
}

func poolIPAtOffset(pool netip.Prefix, offset int) netip.Addr {
	ip := pool.Addr()
	for range offset {
		ip = ip.Next()
		if !ip.IsValid() {
			return netip.Addr{}
		}
	}
	if !pool.Contains(ip) {
		return netip.Addr{}
	}
	return ip
}

func updateProfileMetadata(st *state.State, statuses []tailmixprofile.Status) {
	byID := map[string]tailmixprofile.Status{}
	for _, ps := range statuses {
		byID[ps.ProfileID] = ps
	}
	for i := range st.Profiles {
		if ps, ok := byID[st.Profiles[i].ID]; ok && ps.MagicDNSSuffix != "" {
			st.Profiles[i].MagicDNSSuffix = ps.MagicDNSSuffix
		}
	}
}

// reachableTarget is either a peer node or a Tailscale Service. Both kinds of
// target receive the same effective-address, DNS, and packet-mapping treatment.
type reachableTarget struct {
	ID      string
	DNSName string
	IPs     []netip.Addr
}

func reachableTargets(status tailmixprofile.Status) []reachableTarget {
	targets := make([]reachableTarget, 0, len(status.Peers)+len(status.Services))
	for _, peer := range status.Peers {
		targets = append(targets, reachableTarget{
			ID: peer.NodeID, DNSName: peer.DNSName, IPs: peer.TailscaleIPs,
		})
	}
	for _, service := range status.Services {
		targets = append(targets, reachableTarget{
			ID: service.Name, DNSName: service.DNSName, IPs: service.TailscaleIPs,
		})
	}
	return targets
}

func LeaseTargets(statuses []tailmixprofile.Status) []effectiveip.Node {
	var nodes []effectiveip.Node
	for _, ps := range statuses {
		for _, target := range reachableTargets(ps) {
			if target.ID == "" {
				continue
			}
			for _, ip := range target.IPs {
				nodes = append(nodes, effectiveip.Node{ProfileID: ps.ProfileID, NodeID: target.ID, CanonicalIP: ip})
			}
		}
	}
	sort.Slice(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if a.ProfileID != b.ProfileID {
			return a.ProfileID < b.ProfileID
		}
		if a.NodeID != b.NodeID {
			return a.NodeID < b.NodeID
		}
		return a.CanonicalIP.Compare(b.CanonicalIP) < 0
	})
	return nodes
}

func LeasesFromState(stLeases []state.EffectiveLease) []effectiveip.Lease {
	leases := make([]effectiveip.Lease, 0, len(stLeases))
	for _, lease := range stLeases {
		if lease.ProfileID == "" || lease.NodeID == "" || !lease.CanonicalIP.IsValid() || !lease.EffectiveIP.IsValid() || lease.CanonicalIP.Is6() != lease.EffectiveIP.Is6() {
			continue
		}
		leases = append(leases, effectiveip.Lease{
			NodeKey: effectiveip.NodeKey{
				ProfileID:   lease.ProfileID,
				NodeID:      lease.NodeID,
				CanonicalIP: lease.CanonicalIP,
			},
			EffectiveIP: lease.EffectiveIP,
		})
	}
	return leases
}

// Plan is the configuration derived from desired state and profile statuses.
type Plan struct {
	State        state.State
	ActiveLeases []effectiveip.Lease
	IPPolicy     routingpolicy.IPPlan
	DNSPolicy    routingpolicy.DNSPlan
	Table        packetmap.Table
	HostConfig   hosttun.Config
	DNSConfig    tailmixdns.LiveConfig
}

// build derives a complete plan from scratch. Planner uses it after
// desired-state changes; tests use it as the reference for incremental updates.
func build(st state.State, statuses []tailmixprofile.Status) (Plan, error) {
	st.Profiles = slices.Clone(st.Profiles)
	updateProfileMetadata(&st, statuses)
	if err := EnsureHostIPs(&st); err != nil {
		return Plan{}, err
	}
	st.Leases = normalizeLeases(st.Leases)
	leases, err := newLeaseCache(st)
	if err != nil {
		return Plan{}, err
	}
	activeLeases, persisted, err := leases.update(st, statuses)
	if err != nil {
		return Plan{}, fmt.Errorf("assign effective addresses: %w", err)
	}
	st.Leases = persisted
	ipPolicy := routingpolicy.BuildIP(st, statuses)
	dnsPolicy := routingpolicy.BuildDNS(st, statuses)
	table, hostCfg, err := configWithPolicy(st, statuses, activeLeases, ipPolicy)
	if err != nil {
		return Plan{}, err
	}
	dnsConfig, err := DNSLiveConfig(st, statuses, activeLeases, dnsPolicy)
	if err != nil {
		return Plan{}, err
	}
	return Plan{
		State:        st,
		ActiveLeases: activeLeases,
		IPPolicy:     ipPolicy,
		DNSPolicy:    dnsPolicy,
		Table:        table,
		HostConfig:   hostCfg,
		DNSConfig:    dnsConfig,
	}, nil
}

func DNSLiveConfig(st state.State, statuses []tailmixprofile.Status, leases []effectiveip.Lease, policy routingpolicy.DNSPlan) (tailmixdns.LiveConfig, error) {
	byKey := make(map[effectiveip.NodeKey]netip.Addr, len(leases))
	for _, lease := range leases {
		if existing, ok := byKey[lease.NodeKey]; ok && existing != lease.EffectiveIP {
			return tailmixdns.LiveConfig{}, fmt.Errorf("target %+v has conflicting effective IP leases %v and %v", lease.NodeKey, existing, lease.EffectiveIP)
		}
		byKey[lease.NodeKey] = lease.EffectiveIP
	}
	suffixByProfile := map[string]string{}
	type candidateRecord struct {
		record tailmixdns.Record
		owner  string
	}
	var candidates []candidateRecord
	for _, ps := range statuses {
		if ps.MagicDNSSuffix == "" {
			continue
		}
		suffixByProfile[ps.ProfileID] = ps.MagicDNSSuffix
		addRecords := func(nodeID, name string, canonicalIPs []netip.Addr, self bool) error {
			if name == "" {
				return nil
			}
			for _, canonical := range canonicalIPs {
				effective := NATIPFor(st, canonical)
				if !self {
					key := effectiveip.NodeKey{ProfileID: ps.ProfileID, NodeID: nodeID, CanonicalIP: canonical}
					var ok bool
					effective, ok = byKey[key]
					if !ok {
						return fmt.Errorf("profile %q MagicDNS name %q IP %v has no effective lease", ps.ProfileID, name, canonical)
					}
				}
				if !effective.IsValid() {
					return fmt.Errorf("profile %q MagicDNS name %q has no host NAT address for %v", ps.ProfileID, name, canonical)
				}
				candidates = append(candidates, candidateRecord{
					owner: ps.ProfileID,
					record: tailmixdns.Record{
						ProfileID:   ps.ProfileID,
						Name:        name,
						EffectiveIP: effective,
					},
				})
			}
			return nil
		}
		if err := addRecords(ps.SelfNodeID, ps.SelfDNSName, ps.SelfIPs, true); err != nil {
			return tailmixdns.LiveConfig{}, err
		}
		for _, target := range reachableTargets(ps) {
			if err := addRecords(target.ID, target.DNSName, target.IPs, false); err != nil {
				return tailmixdns.LiveConfig{}, err
			}
		}
	}
	var records []tailmixdns.Record
	domainOwners := map[string]bool{}
	sharedByName := map[string][]candidateRecord{}
	for _, candidate := range candidates {
		name := routingpolicy.NormalizeDomain(candidate.record.Name)
		entry, matched := policy.Resolve(name)
		if matched {
			if entry.Active && entry.ProfileID == candidate.owner {
				records = append(records, candidate.record)
				domainOwners[candidate.owner] = true
			}
			continue
		}
		sharedByName[name] = append(sharedByName[name], candidate)
	}
	routeBySuffix := map[string]tailmixdns.Route{}
	addPolicyRoute := func(entry routingpolicy.DNSEntry) {
		resolvers := entry.Resolvers
		if !entry.Active {
			resolvers = nil
		}
		routeBySuffix[entry.Domain] = tailmixdns.Route{
			Suffix:     entry.Domain,
			ProfileID:  entry.ProfileID,
			ProfileDNS: entry.ProfileDNS && entry.Active,
			Resolvers:  resolvers,
		}
		if entry.Active && entry.Source == "magicdns" && entry.ProfileID != "" {
			domainOwners[entry.ProfileID] = true
		}
	}
	for _, entry := range policy.Automatic {
		if hasDNSPolicyDomain(entry.Domain, policy.Exact) || hasDNSPolicyDomain(entry.Domain, policy.Imported) {
			continue
		}
		addPolicyRoute(entry)
	}
	for _, entry := range policy.Imported {
		if hasDNSPolicyDomain(entry.Domain, policy.Exact) {
			continue
		}
		addPolicyRoute(entry)
	}
	for _, entry := range policy.Exact {
		addPolicyRoute(entry)
	}
	for name, candidates := range sharedByName {
		owner := candidates[0].owner
		if slices.ContainsFunc(candidates, func(c candidateRecord) bool { return c.owner != owner }) {
			continue
		}
		for _, candidate := range candidates {
			records = append(records, candidate.record)
		}
		domainOwners[owner] = true
		routeBySuffix[name] = tailmixdns.Route{Suffix: name}
	}
	var domains []tailmixdns.Domain
	for profileID := range domainOwners {
		if suffix := suffixByProfile[profileID]; suffix != "" {
			domains = append(domains, tailmixdns.Domain{
				ProfileID:         profileID,
				Suffix:            suffix,
				AuthoritativeOnly: true,
			})
		}
	}
	sort.Slice(domains, func(i, j int) bool {
		if domains[i].Suffix != domains[j].Suffix {
			return domains[i].Suffix < domains[j].Suffix
		}
		return domains[i].ProfileID < domains[j].ProfileID
	})
	sort.Slice(records, func(i, j int) bool {
		if records[i].Name != records[j].Name {
			return records[i].Name < records[j].Name
		}
		return records[i].EffectiveIP.Compare(records[j].EffectiveIP) < 0
	})
	routes := make([]tailmixdns.Route, 0, len(routeBySuffix))
	for _, route := range routeBySuffix {
		routes = append(routes, route)
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Suffix < routes[j].Suffix })
	addresses := splitDNSAddresses(st, statuses, byKey)
	for i := range routes {
		routes[i].Addresses = addresses[routes[i].ProfileID]
	}
	searchDomains := make([]string, 0, len(policy.Search.Installed))
	for _, domain := range policy.Search.Installed {
		searchDomains = append(searchDomains, domain.Domain)
	}
	return tailmixdns.LiveConfig{
		Domains:       domains,
		Records:       records,
		Routes:        routes,
		SearchDomains: searchDomains,
	}, nil
}

// splitDNSAddresses maps each profile's canonical self and peer or Service
// addresses to their effective IPs for this host. It covers the whole netmap,
// not only the names in DNSLiveConfig's records, so a split-DNS answer for a
// node without a MagicDNS name is still translated. Keys are profile IDs and
// a profile's map is never used for another profile's routes.
func splitDNSAddresses(st state.State, statuses []tailmixprofile.Status, byKey map[effectiveip.NodeKey]netip.Addr) map[string]map[netip.Addr]netip.Addr {
	out := make(map[string]map[netip.Addr]netip.Addr, len(statuses))
	for _, ps := range statuses {
		addresses := map[netip.Addr]netip.Addr{}
		for _, canonical := range ps.SelfIPs {
			if effective := NATIPFor(st, canonical); effective.IsValid() {
				addresses[canonical] = effective
			}
		}
		for _, target := range reachableTargets(ps) {
			for _, canonical := range target.IPs {
				key := effectiveip.NodeKey{ProfileID: ps.ProfileID, NodeID: target.ID, CanonicalIP: canonical}
				if effective, ok := byKey[key]; ok && effective.IsValid() {
					addresses[canonical] = effective
				}
			}
		}
		out[ps.ProfileID] = addresses
	}
	return out
}

func hasDNSPolicyDomain(domain string, entries []routingpolicy.DNSEntry) bool {
	for _, entry := range entries {
		if entry.Domain == domain {
			return true
		}
	}
	return false
}

func configWithPolicy(st state.State, statuses []tailmixprofile.Status, leases []effectiveip.Lease, policy routingpolicy.IPPlan) (packetmap.Table, hosttun.Config, error) {
	table, routes, err := peerConfig(st, statuses, leases)
	if err != nil {
		return packetmap.Table{}, hosttun.Config{}, err
	}
	return configRoutes(st, statuses, table, routes.Routes, policy)
}

func profileSources(st state.State, statuses []tailmixprofile.Status) (map[packetmap.SourceKey]packetmap.Source, error) {
	sources := make(map[packetmap.SourceKey]packetmap.Source, len(statuses)*2)
	for _, ps := range statuses {
		for _, canonical := range ps.SelfIPs {
			sourceKey := packetmap.SourceKey{ProfileID: ps.ProfileID, IPv6: canonical.Is6()}
			if existing, ok := sources[sourceKey]; ok && existing.CanonicalIP != canonical {
				return nil, fmt.Errorf("profile %q has multiple %s self addresses", ps.ProfileID, ipFamily(canonical))
			}
			hostIP := NATIPFor(st, canonical)
			if !hostIP.IsValid() {
				return nil, fmt.Errorf("profile %q has no host NAT address for %v", ps.ProfileID, canonical)
			}
			sources[sourceKey] = packetmap.Source{HostIP: hostIP, CanonicalIP: canonical}
		}
	}
	return sources, nil
}

func peerConfig(st state.State, statuses []tailmixprofile.Status, leases []effectiveip.Lease) (packetmap.Table, hosttun.Config, error) {
	byKey := map[effectiveip.NodeKey]netip.Addr{}
	for _, lease := range leases {
		if existing, ok := byKey[lease.NodeKey]; ok && existing != lease.EffectiveIP {
			return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("target %+v has conflicting effective IP leases %v and %v", lease.NodeKey, existing, lease.EffectiveIP)
		}
		byKey[lease.NodeKey] = lease.EffectiveIP
	}
	table := packetmap.Table{
		Destinations: new(bart.Table[packetmap.Destination]),
		InboundPeers: map[string]*bart.Table[netip.Addr]{},
	}
	var hostCfg hosttun.Config
	sources, err := profileSources(st, statuses)
	if err != nil {
		return packetmap.Table{}, hosttun.Config{}, err
	}
	table.Sources = sources
	for _, ps := range statuses {
		for _, target := range reachableTargets(ps) {
			for _, canonical := range target.IPs {
				key := effectiveip.NodeKey{ProfileID: ps.ProfileID, NodeID: target.ID, CanonicalIP: canonical}
				effective, ok := byKey[key]
				if !ok {
					return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q target %q IP %v has no effective lease", ps.ProfileID, target.ID, canonical)
				}
				effectivePrefix := netip.PrefixFrom(effective, effective.BitLen())
				if existing, ok := table.Destinations.Get(effectivePrefix); ok && (existing.ProfileID != ps.ProfileID || existing.CanonicalIP != canonical) {
					return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("effective destination %v maps to multiple targets", effective)
				}
				table.Destinations.Insert(effectivePrefix, packetmap.Destination{ProfileID: ps.ProfileID, CanonicalIP: canonical})
				inbound := table.InboundPeers[ps.ProfileID]
				if inbound == nil {
					inbound = new(bart.Table[netip.Addr])
					table.InboundPeers[ps.ProfileID] = inbound
				}
				canonicalPrefix := netip.PrefixFrom(canonical, canonical.BitLen())
				if existing, ok := inbound.Get(canonicalPrefix); ok && existing != effective {
					return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q canonical target IP %v maps to multiple effective IPs", ps.ProfileID, canonical)
				}
				inbound.Insert(canonicalPrefix, effective)
				source, ok := table.Sources[packetmap.SourceKey{ProfileID: ps.ProfileID, IPv6: canonical.Is6()}]
				if !ok {
					return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q target %v has no matching %s self address", ps.ProfileID, canonical, ipFamily(canonical))
				}
				hostCfg.Routes = append(hostCfg.Routes, hosttun.Route{
					Destination: effectivePrefix,
					Source:      source.HostIP,
				})
			}
		}
	}
	return table, hostCfg, nil
}

func configRoutes(st state.State, statuses []tailmixprofile.Status, table packetmap.Table, peerRoutes []hosttun.Route, policy routingpolicy.IPPlan) (packetmap.Table, hosttun.Config, error) {
	table.ExactRoutes = new(bart.Table[packetmap.SubnetRoute])
	table.ImportedRoutes = new(bart.Table[packetmap.SubnetRoute])
	table.ExitRoutes = new(bart.Table[packetmap.SubnetRoute])
	hostCfg := hosttun.Config{Routes: slices.Clone(peerRoutes)}
	// Retained leases still need host routes so attempts to use a departed
	// target reach the mux and refresh its grace period. They have no peer
	// mapping or DNS records; fail closed rather than falling through to an
	// exit node or subnet route.
	for _, lease := range st.Leases {
		ip := lease.EffectiveIP
		if !ip.IsValid() {
			continue
		}
		prefix := netip.PrefixFrom(ip, ip.BitLen())
		if _, active := table.Destinations.Get(prefix); active {
			continue
		}
		poolRaw := st.SyntheticPool
		if ip.Is6() {
			poolRaw = st.SyntheticPoolV6
		}
		pool, err := netip.ParsePrefix(poolRaw)
		if err != nil || !pool.Contains(ip) {
			continue
		}
		table.ExactRoutes.Insert(prefix, packetmap.SubnetRoute{})
		hostCfg.Routes = append(hostCfg.Routes, hosttun.Route{
			Destination: prefix,
			Source:      NATIPFor(st, ip),
		})
	}
	for _, entry := range policy.Exact {
		if RouteOverlapsReserved(st, entry.Prefix) {
			return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("bound route %v overlaps a tailmix reserved range", entry.Prefix)
		}
		table.ExactRoutes.Insert(entry.Prefix, packetmap.SubnetRoute{ProfileID: entry.ProfileID, Active: entry.Active})
		if entry.Active {
			if _, ok := table.Sources[packetmap.SourceKey{ProfileID: entry.ProfileID, IPv6: entry.Prefix.Addr().Is6()}]; !ok {
				return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q route %v has no matching self address", entry.ProfileID, entry.Prefix)
			}
			hostCfg.Routes = append(hostCfg.Routes, hosttun.Route{
				Destination: entry.Prefix,
				Source:      NATIPFor(st, entry.Prefix.Addr()),
			})
		}
	}
	for _, entry := range policy.Imported {
		active := entry.Active && !RouteOverlapsReserved(st, entry.Prefix)
		table.ImportedRoutes.Insert(entry.Prefix, packetmap.SubnetRoute{ProfileID: entry.ProfileID, Active: active})
		if active {
			if _, ok := table.Sources[packetmap.SourceKey{ProfileID: entry.ProfileID, IPv6: entry.Prefix.Addr().Is6()}]; !ok {
				return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q imported route %v has no matching self address", entry.ProfileID, entry.Prefix)
			}
			hostCfg.Routes = append(hostCfg.Routes, hosttun.Route{
				Destination: entry.Prefix,
				Source:      NATIPFor(st, entry.Prefix.Addr()),
			})
		}
	}
	if exitProfileID := ActiveExitProfile(st, statuses); exitProfileID != "" {
		for _, ipv6 := range []bool{false, true} {
			if _, ok := table.Sources[packetmap.SourceKey{ProfileID: exitProfileID, IPv6: ipv6}]; !ok {
				continue
			}
			defaultRoute := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			if ipv6 {
				defaultRoute = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			}
			table.ExitRoutes.Insert(defaultRoute, packetmap.SubnetRoute{ProfileID: exitProfileID, Active: true})
			for _, route := range splitDefaultRoutes(ipv6) {
				hostCfg.Routes = append(hostCfg.Routes, hosttun.Route{
					Destination: route,
					Source:      NATIPFor(st, route.Addr()),
					Exit:        true,
				})
			}
		}
	}
	serviceIPs := []netip.Addr{st.DNSIP, tailmixdns.ServiceIP()}
	for _, serviceIP := range serviceIPs {
		if !serviceIP.IsValid() {
			return packetmap.Table{}, hosttun.Config{}, errors.New("MagicDNS service address is unavailable")
		}
		for key, source := range table.Sources {
			if source.HostIP == serviceIP {
				return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q host NAT IP conflicts with MagicDNS service IP %v", key.ProfileID, serviceIP)
			}
		}
		if destination, ok := table.Destinations.Lookup(serviceIP); ok {
			return packetmap.Table{}, hosttun.Config{}, fmt.Errorf("profile %q effective target IP conflicts with MagicDNS service IP %v", destination.ProfileID, serviceIP)
		}
	}
	if !st.NATIP.IsValid() {
		return packetmap.Table{}, hosttun.Config{}, errors.New("host IPv4 NAT address is unavailable")
	}
	hostCfg.LocalAddrs = append(hostCfg.LocalAddrs, netip.PrefixFrom(st.NATIP, st.NATIP.BitLen()))
	needsIPv6 := false
	for key := range table.Sources {
		if key.IPv6 {
			needsIPv6 = true
			break
		}
	}
	for _, route := range hostCfg.Routes {
		if route.Source.Is6() {
			needsIPv6 = true
			break
		}
	}
	if needsIPv6 {
		hostCfg.LocalAddrs = append(hostCfg.LocalAddrs, netip.PrefixFrom(st.NATIPv6, st.NATIPv6.BitLen()))
	}
	hostCfg.Routes = append(hostCfg.Routes,
		hosttun.Route{
			Destination: netip.PrefixFrom(st.DNSIP, st.DNSIP.BitLen()),
			Source:      st.NATIP,
		},
		hosttun.Route{
			Destination: netip.PrefixFrom(tailmixdns.ServiceIP(), tailmixdns.ServiceIP().BitLen()),
			Source:      st.NATIP,
			Optional:    true,
		},
	)
	return table, hostCfg, nil
}

func ActiveExitProfile(st state.State, statuses []tailmixprofile.Status) string {
	if st.ExitNode == nil {
		return ""
	}
	for _, status := range statuses {
		if status.ProfileID == st.ExitNode.ProfileID &&
			(status.BackendState == "" || status.BackendState == "Running") &&
			status.ExitNodeID == st.ExitNode.NodeID {
			return status.ProfileID
		}
	}
	return ""
}

// Split defaults take precedence over the host's ordinary default without
// replacing it. The tsnet fork publishes the interface owning the underlying
// /0 route through the netns fork, and the Darwin host router gives that
// interface its own scoped default. Together those keep netns-bound underlay
// sockets out of these aggregate TUN routes.
func splitDefaultRoutes(ipv6 bool) []netip.Prefix {
	if ipv6 {
		return []netip.Prefix{
			netip.MustParsePrefix("::/1"),
			netip.MustParsePrefix("8000::/1"),
		}
	}
	return []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
	}
}

func RouteOverlapsReserved(st state.State, prefix netip.Prefix) bool {
	for _, reserved := range []netip.Prefix{tsaddr.CGNATRange(), tsaddr.TailscaleULARange()} {
		if prefixesOverlap(prefix, reserved) {
			return true
		}
	}
	for _, raw := range []string{st.SyntheticPool, st.SyntheticPoolV6} {
		pool, err := netip.ParsePrefix(raw)
		if err == nil && prefixesOverlap(prefix, pool) {
			return true
		}
	}
	for _, addr := range []netip.Addr{st.NATIP, st.NATIPv6, st.DNSIP, tailmixdns.ServiceIP()} {
		if addr.IsValid() && prefix.Addr().Is6() == addr.Is6() && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func prefixesOverlap(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr().BitLen() != b.Addr().BitLen() {
		return false
	}
	a, b = a.Masked(), b.Masked()
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

func NATIPFor(st state.State, canonical netip.Addr) netip.Addr {
	if canonical.Is6() {
		return st.NATIPv6
	}
	return st.NATIP
}

func ipFamily(ip netip.Addr) string {
	if ip.Is6() {
		return "IPv6"
	}
	return "IPv4"
}

func LeasesToState(leases []effectiveip.Lease) []state.EffectiveLease {
	out := make([]state.EffectiveLease, 0, len(leases))
	for _, lease := range leases {
		out = append(out, state.EffectiveLease{
			ProfileID:   lease.NodeKey.ProfileID,
			NodeID:      lease.NodeKey.NodeID,
			CanonicalIP: lease.NodeKey.CanonicalIP,
			EffectiveIP: lease.EffectiveIP,
		})
	}
	return out
}
