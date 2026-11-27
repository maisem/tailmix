package wireguardcfg

import "slices"

// Equal reports whether c and other contain the same configuration.
func (c Config) Equal(other Config) bool {
	return c.Version == other.Version && c.Name == other.Name && c.DNSSuffix == other.DNSSuffix &&
		c.ListenPort == other.ListenPort && slices.Equal(c.Addresses, other.Addresses) &&
		c.PacketFilter.Equal(other.PacketFilter) && slices.EqualFunc(c.Peers, other.Peers, Peer.Equal)
}

// Equal reports whether p and other describe the same peer.
func (p Peer) Equal(other Peer) bool {
	return p.Name == other.Name && p.PublicKey == other.PublicKey && p.HasPresharedKey == other.HasPresharedKey &&
		p.Endpoint == other.Endpoint && p.Keepalive == other.Keepalive && p.ExitNode == other.ExitNode &&
		slices.Equal(p.Addresses, other.Addresses) && slices.Equal(p.Routes, other.Routes)
}
