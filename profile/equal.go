package profile

import (
	"slices"

	"tailscale.com/types/dnstype"
)

// Equal reports whether s and other describe the same status.
func (s Status) Equal(other Status) bool {
	return s.ProfileID == other.ProfileID && s.Alias == other.Alias && s.Kind == other.Kind &&
		s.MagicDNSSuffix == other.MagicDNSSuffix && s.BackendState == other.BackendState &&
		s.AuthURL == other.AuthURL && s.SelfNodeID == other.SelfNodeID && s.SelfDNSName == other.SelfDNSName &&
		s.PeerCount == other.PeerCount && s.ShieldsUp == other.ShieldsUp && s.RouteAll == other.RouteAll &&
		s.ExitNodeID == other.ExitNodeID && s.PublicKey == other.PublicKey && s.ListenPort == other.ListenPort &&
		slices.Equal(s.SelfIPs, other.SelfIPs) && slices.EqualFunc(s.Peers, other.Peers, PeerStatus.Equal) &&
		slices.EqualFunc(s.Services, other.Services, ServiceStatus.Equal) &&
		slices.Equal(s.AvailableRoutes, other.AvailableRoutes) &&
		slices.EqualFunc(s.DNSRoutes, other.DNSRoutes, DNSRouteStatus.Equal) && slices.Equal(s.SearchDomains, other.SearchDomains)
}

// Equal reports whether p and other describe the same peer.
func (p PeerStatus) Equal(other PeerStatus) bool {
	return p.NodeID == other.NodeID && p.DNSName == other.DNSName && p.PublicKey == other.PublicKey &&
		p.Endpoint == other.Endpoint && p.Online == other.Online && p.LastHandshake == other.LastHandshake &&
		p.RxBytes == other.RxBytes && p.TxBytes == other.TxBytes && p.ExitNode == other.ExitNode &&
		p.ExitNodeOption == other.ExitNodeOption && equalLocation(p.Location, other.Location) &&
		slices.Equal(p.TailscaleIPs, other.TailscaleIPs)
}

func equalLocation(a, b *PeerLocation) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// Equal reports whether s and other describe the same service.
func (s ServiceStatus) Equal(other ServiceStatus) bool {
	return s.Name == other.Name && s.DNSName == other.DNSName && slices.Equal(s.TailscaleIPs, other.TailscaleIPs)
}

// Equal reports whether r and other describe the same DNS route.
func (r DNSRouteStatus) Equal(other DNSRouteStatus) bool {
	return r.Domain == other.Domain && r.Source == other.Source && slices.EqualFunc(r.Resolvers, other.Resolvers, (*dnstype.Resolver).Equal)
}
