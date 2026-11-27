package networkplan

import (
	"slices"

	tailmixdns "github.com/maisem/tailmix/dns"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/routingpolicy"
	"github.com/maisem/tailmix/state"
)

// Changes identifies the outputs replaced by a planner update.
type Changes struct {
	State   bool
	Mapping bool
	DNS     bool
}

// Planner retains derived configuration across status snapshots.
// Its zero value is ready to use. Calls must be serialized, and returned plans
// must be treated as immutable. Failed updates preserve the last successful plan.
type Planner struct {
	ready    bool
	plan     Plan
	state    state.State
	statuses []tailmixprofile.Status
	leases   *leaseCache
}

type statusChanges struct {
	leases, peers, mapping, dns, metadata bool
}

// Update rebuilds only the components affected by effective input changes.
// Status-only changes, including ordinary peer liveness and traffic counters,
// do not change the plan. Desired-state mutations invalidate all components.
func (p *Planner) Update(st state.State, statuses []tailmixprofile.Status) (_ Plan, _ Changes, retErr error) {
	defer func() {
		if retErr != nil {
			p.leases = nil
		}
	}()
	if !p.ready || !p.state.Equal(st) {
		plan, err := build(state.Clone(st), statuses)
		if err != nil {
			return Plan{}, Changes{}, err
		}
		changes := Changes{State: !p.ready || !p.state.Equal(plan.State), Mapping: true, DNS: true}
		p.leases = nil
		p.remember(plan, statuses)
		return plan, changes, nil
	}
	delta := p.compare(statuses)
	if delta == (statusChanges{}) {
		return p.plan, Changes{}, nil
	}
	plan := p.plan
	if delta.metadata {
		plan.State.Profiles = slices.Clone(plan.State.Profiles)
		updateProfileMetadata(&plan.State, statuses)
	}
	if delta.leases {
		var err error
		if p.leases == nil {
			p.leases, err = newLeaseCache(plan.State)
			if err != nil {
				return Plan{}, Changes{}, err
			}
		}
		plan.ActiveLeases, plan.State.Leases, err = p.leases.update(plan.State, statuses)
		if err != nil {
			return Plan{}, Changes{}, err
		}
	}
	if delta.mapping {
		plan.IPPolicy = routingpolicy.BuildIP(plan.State, statuses)
		var err error
		// Config puts one route per active lease before policy/service routes.
		peerRoutes := p.plan.HostConfig.Routes[:len(p.plan.ActiveLeases)]
		if delta.peers {
			plan.Table, peerRoutes, err = updatePeerConfig(plan.State, statuses, plan.Table, p.plan.ActiveLeases, plan.ActiveLeases)
			if err != nil {
				return Plan{}, Changes{}, err
			}
		}
		plan.Table, plan.HostConfig, err = configRoutes(plan.State, statuses, plan.Table, peerRoutes, plan.IPPolicy)
		if err != nil {
			return Plan{}, Changes{}, err
		}
	}
	if delta.dns {
		plan.DNSPolicy = routingpolicy.BuildDNS(plan.State, statuses)
		var err error
		plan.DNSConfig, err = DNSLiveConfig(plan.State, statuses, plan.ActiveLeases, plan.DNSPolicy)
		if err != nil {
			return Plan{}, Changes{}, err
		}
	}
	changes := Changes{State: !p.state.Equal(plan.State), Mapping: delta.mapping, DNS: delta.dns}
	p.remember(plan, statuses)
	return plan, changes, nil
}

func (p *Planner) compare(statuses []tailmixprofile.Status) (delta statusChanges) {
	if len(statuses) != len(p.statuses) {
		return statusChanges{leases: true, peers: true, mapping: true, dns: true, metadata: true}
	}
	for _, current := range statuses {
		previous, ok := p.previous(current.ProfileID)
		if !ok {
			return statusChanges{leases: true, peers: true, mapping: true, dns: true, metadata: true}
		}
		if current.BackendState != previous.BackendState || current.ExitNodeID != previous.ExitNodeID {
			delta.mapping, delta.dns = true, true
		}
		if !slices.Equal(current.SelfIPs, previous.SelfIPs) {
			delta.peers, delta.mapping, delta.dns = true, true, true
		}
		if !slices.Equal(current.AvailableRoutes, previous.AvailableRoutes) {
			delta.mapping = true
		}
		if current.MagicDNSSuffix != previous.MagicDNSSuffix {
			delta.dns, delta.metadata = true, true
		}
		if current.SelfNodeID != previous.SelfNodeID || current.SelfDNSName != previous.SelfDNSName ||
			!slices.Equal(current.SearchDomains, previous.SearchDomains) ||
			!slices.EqualFunc(current.DNSRoutes, previous.DNSRoutes, tailmixprofile.DNSRouteStatus.Equal) {
			delta.dns = true
		}
		if len(current.Peers) != len(previous.Peers) || len(current.Services) != len(previous.Services) {
			delta.leases = true
			continue
		}
		for i, peer := range current.Peers {
			old := previous.Peers[i]
			if peer.NodeID != old.NodeID || !slices.Equal(peer.TailscaleIPs, old.TailscaleIPs) {
				delta.leases = true
			}
			if peer.DNSName != old.DNSName {
				delta.dns = true
			}
		}
		for i, service := range current.Services {
			old := previous.Services[i]
			if service.Name != old.Name || !slices.Equal(service.TailscaleIPs, old.TailscaleIPs) {
				delta.leases = true
			}
			if service.DNSName != old.DNSName {
				delta.dns = true
			}
		}
	}
	if delta.leases {
		delta.peers, delta.mapping, delta.dns = true, true, true
	}
	return delta
}

func (p *Planner) previous(id string) (tailmixprofile.Status, bool) {
	for _, status := range p.statuses {
		if status.ProfileID == id {
			return status, true
		}
	}
	return tailmixprofile.Status{}, false
}

func (p *Planner) remember(plan Plan, statuses []tailmixprofile.Status) {
	if !p.ready || !p.state.Equal(plan.State) {
		p.state = state.Clone(plan.State)
	}
	// Own only the data used by compare. Reuse unchanged address slices rather
	// than allocating once per existing peer on a one-peer update.
	next := make([]tailmixprofile.Status, len(statuses))
	for i, status := range statuses {
		old, _ := p.previous(status.ProfileID)
		peers := old.Peers
		if len(peers) != len(status.Peers) {
			peers = make([]tailmixprofile.PeerStatus, len(status.Peers))
		}
		for j, peer := range status.Peers {
			ips := peers[j].TailscaleIPs
			if !slices.Equal(ips, peer.TailscaleIPs) {
				ips = slices.Clone(peer.TailscaleIPs)
			}
			peers[j] = tailmixprofile.PeerStatus{NodeID: peer.NodeID, DNSName: peer.DNSName, TailscaleIPs: ips}
		}
		services := old.Services
		if len(services) != len(status.Services) {
			services = make([]tailmixprofile.ServiceStatus, len(status.Services))
		}
		for j, service := range status.Services {
			ips := services[j].TailscaleIPs
			if !slices.Equal(ips, service.TailscaleIPs) {
				ips = slices.Clone(service.TailscaleIPs)
			}
			services[j] = tailmixprofile.ServiceStatus{Name: service.Name, DNSName: service.DNSName, TailscaleIPs: ips}
		}
		status.Peers, status.Services = peers, services
		status.SelfIPs = append(old.SelfIPs[:0], status.SelfIPs...)
		status.AvailableRoutes = append(old.AvailableRoutes[:0], status.AvailableRoutes...)
		status.SearchDomains = append(old.SearchDomains[:0], status.SearchDomains...)
		if slices.EqualFunc(old.DNSRoutes, status.DNSRoutes, tailmixprofile.DNSRouteStatus.Equal) {
			status.DNSRoutes = old.DNSRoutes
		} else {
			status.DNSRoutes = cloneDNSRoutes(status.DNSRoutes)
		}
		next[i] = status
	}
	p.statuses, p.plan, p.ready = next, plan, true
}

func cloneDNSRoutes(routes []tailmixprofile.DNSRouteStatus) []tailmixprofile.DNSRouteStatus {
	next := slices.Clone(routes)
	for i := range next {
		next[i].Resolvers = tailmixdns.CloneResolvers(next[i].Resolvers)
	}
	return next
}
