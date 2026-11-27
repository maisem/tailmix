package controlapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

type peerReadBackend struct{ recordingBackend }

func (*peerReadBackend) ListPeers(_ context.Context, profile string) (ProfilePeers, error) {
	return ProfilePeers{ProfileID: profile, Peers: []Peer{{
		NodeID: "node-1", SupportsSSH: true, EffectiveAddresses: []netip.Addr{netip.MustParseAddr("100.127.0.2")},
	}}}, nil
}

func (*peerReadBackend) PeerSSHTarget(_ context.Context, profile, node string) (PeerSSHTarget, error) {
	return PeerSSHTarget{ProfileID: profile, NodeID: node,
		Address: netip.MustParseAddr("100.127.0.2"), HostKeys: []string{"ssh-ed25519 advertised"}}, nil
}

func TestPeerReadRoutesAndJSON(t *testing.T) {
	handler := Handler(&peerReadBackend{})
	for _, path := range []string{
		"/v1/profiles/by-id/p_one/peers", "/v1/profiles/by-id/p_one/peers/node-1/ssh",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, response.Code, response.Body)
		}
		var object map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &object); err != nil || object["profileId"] != "p_one" {
			t.Fatalf("response = %s, %v", response.Body, err)
		}
		if path[len(path)-3:] == "ssh" && (object["nodeId"] != "node-1" || len(object) != 4) {
			t.Fatalf("target response = %s", response.Body)
		}
	}
	response := httptest.NewRecorder()
	Handler(&recordingBackend{}).ServeHTTP(response,
		httptest.NewRequest(http.MethodGet, "/v1/profiles/by-id/p_one/peers/node-1/ssh", nil))
	if response.Code == http.StatusOK {
		t.Fatal("backend without peer support accepted target read")
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost,
		"/v1/profiles/by-id/p_one/peers/node-1/ssh", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("target mutation status = %d", response.Code)
	}
}
