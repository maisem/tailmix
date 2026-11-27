package main

import (
	"context"
	"net/netip"
	"slices"
	"sort"

	"github.com/maisem/tailmix/controlapi"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
)

func (s *supervisor) ListPeers(ctx context.Context, profileID string) (controlapi.ProfilePeers, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status, err := s.peerStatusLocked(ctx, profileID)
	if err != nil {
		return controlapi.ProfilePeers{}, err
	}
	result := controlapi.ProfilePeers{ProfileID: profileID, Peers: []controlapi.Peer{}}
	for _, peer := range status.Peers {
		addresses := s.peerAddressesLocked(profileID, peer)
		if len(addresses) == 0 {
			continue
		}
		result.Peers = append(result.Peers, controlapi.Peer{
			NodeID: peer.NodeID, DNSName: peer.DNSName, Online: peer.Online,
			SupportsSSH: len(peer.SSHHostKeys) != 0, EffectiveAddresses: addresses,
		})
	}
	sort.Slice(result.Peers, func(i, j int) bool { return result.Peers[i].NodeID < result.Peers[j].NodeID })
	return result, nil
}

func (s *supervisor) PeerSSHTarget(ctx context.Context, profileID, nodeID string) (controlapi.PeerSSHTarget, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validPeerComponent(nodeID) {
		return controlapi.PeerSSHTarget{}, controlapi.NewError("invalid_request", "invalid peer ID")
	}
	status, err := s.peerStatusLocked(ctx, profileID)
	if err != nil {
		return controlapi.PeerSSHTarget{}, err
	}
	for _, peer := range status.Peers {
		if peer.NodeID != nodeID {
			continue
		}
		addresses := s.peerAddressesLocked(profileID, peer)
		if len(peer.SSHHostKeys) == 0 || len(addresses) == 0 {
			break
		}
		return controlapi.PeerSSHTarget{
			ProfileID: profileID, NodeID: nodeID, Address: addresses[0],
			HostKeys: slices.Clone(peer.SSHHostKeys),
		}, nil
	}
	return controlapi.PeerSSHTarget{}, controlapi.NewError("peer_unavailable", "SSH target is unavailable")
}

func validPeerComponent(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." {
		return false
	}
	for _, c := range []byte(value) {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (s *supervisor) peerStatusLocked(ctx context.Context, profileID string) (tailmixprofile.Status, error) {
	if !validPeerComponent(profileID) {
		return tailmixprofile.Status{}, controlapi.NewError("invalid_request", "invalid profile ID")
	}
	// A persisted lease is not proof of a usable route. In particular, retained
	// departed-peer leases and SOCKS-only configurations are not host targets.
	if s.cfg.Mode != "tun" || s.st.Down || s.reconcileErr != "" || s.publishedTUN.Destinations == nil {
		return tailmixprofile.Status{}, controlapi.NewError("profile_unavailable", "peer targets are unavailable")
	}
	for _, configured := range s.st.Profiles {
		if configured.ID != profileID {
			continue
		}
		if configured.Disabled || configured.Removed ||
			(configured.Kind != "" && configured.Kind != state.ProfileKindTailscale) {
			break
		}
		managed := s.runtimes[profileID]
		if managed == nil || engineApplyDegraded(managed.runtime.Engine) {
			break
		}
		// Require a fresh observation without updating cached status or policy.
		// A cached Running status is insufficient after a failed observation.
		status, err := managed.runtime.Engine.Status(ctx)
		if err == nil && status.ProfileID == profileID && status.BackendState == "Running" {
			return status, nil
		}
		break
	}
	return tailmixprofile.Status{}, controlapi.NewError("profile_unavailable", "peer targets are unavailable")
}

func (s *supervisor) peerAddressesLocked(profileID string, peer tailmixprofile.PeerStatus) []netip.Addr {
	var addresses []netip.Addr
	for _, canonical := range peer.TailscaleIPs {
		for _, lease := range s.st.Leases {
			if lease.ProfileID != profileID || lease.NodeID != peer.NodeID ||
				lease.CanonicalIP != canonical || !lease.EffectiveIP.IsValid() {
				continue
			}
			// Match the successfully published exact destination, never a subnet
			// or exit route. No allocation or canonical-address fallback occurs.
			dest, ok := s.publishedTUN.Destinations.Get(netip.PrefixFrom(lease.EffectiveIP, lease.EffectiveIP.BitLen()))
			if ok && dest.ProfileID == profileID && dest.CanonicalIP == canonical {
				addresses = append(addresses, lease.EffectiveIP)
			}
		}
	}
	slices.SortFunc(addresses, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	return slices.Compact(addresses)
}
