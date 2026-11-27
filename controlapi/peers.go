package controlapi

import (
	"context"
	"net/http"
	"net/url"
)

func (c *Client) ListPeers(ctx context.Context, profileID string) (ProfilePeers, error) {
	var out ProfilePeers
	err := c.do(ctx, http.MethodGet, "/v1/profiles/by-id/"+url.PathEscape(profileID)+"/peers", nil, &out)
	return out, err
}

func (c *Client) PeerSSHTarget(ctx context.Context, profileID, nodeID string) (PeerSSHTarget, error) {
	var out PeerSSHTarget
	err := c.do(ctx, http.MethodGet, "/v1/profiles/by-id/"+url.PathEscape(profileID)+"/peers/"+url.PathEscape(nodeID)+"/ssh", nil, &out)
	return out, err
}
