package main

import (
	"testing"
	"time"

	tailmixdns "github.com/maisem/tailmix/dns"
	"github.com/maisem/tailmix/hosttun"
	"github.com/maisem/tailmix/packetmap"
	"github.com/maisem/tailmix/tunmux"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/netmon"
)

type countingHost struct {
	configures int
}

func (h *countingHost) Device() tun.Device             { return nil }
func (h *countingHost) Name() string                   { return "utun42" }
func (h *countingHost) Close() error                   { return nil }
func (h *countingHost) Configure(hosttun.Config) error { h.configures++; return nil }

type countingDNSService struct {
	tailmixdns.Service
	configures int
}

func (s *countingDNSService) ConfigureFull(tailmixdns.LiveConfig) error {
	s.configures++
	return nil
}

func newReapplyTestSupervisor(t *testing.T) (*supervisor, *countingHost, *countingDNSService) {
	t.Helper()
	s := newLifecycleTestSupervisor(t, lifecycleTestState())
	s.cfg.Mode = "tun"
	host := &countingHost{}
	dns := &countingDNSService{}
	s.host = host
	s.dnsService = dns
	s.mux = tunmux.NewMux(nil, nil, packetmap.New(packetmap.Table{}), nil)
	return s, host, dns
}

func TestRelevantNetworkChange(t *testing.T) {
	tests := []struct {
		name  string
		delta *netmon.ChangeDelta
		want  bool
	}{
		{"nil", nil, false},
		{"unchanged", &netmon.ChangeDelta{}, false},
		{"initial state", &netmon.ChangeDelta{IsInitialState: true, DefaultInterfaceChanged: true}, false},
		{"default interface", &netmon.ChangeDelta{DefaultInterfaceChanged: true}, true},
		{"interface addresses", &netmon.ChangeDelta{InterfaceIPsChanged: true}, true},
		{"IP families", &netmon.ChangeDelta{AvailableProtocolsChanged: true}, true},
		{"wake from sleep", &netmon.ChangeDelta{JumpDuration: time.Minute}, true},
		{"proxy settings only", &netmon.ChangeDelta{HasPACOrProxyConfigChanged: true}, false},
	}
	for _, tt := range tests {
		if got := relevantNetworkChange(tt.delta); got != tt.want {
			t.Errorf("%s: relevantNetworkChange = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The plan does not change on a network change, so only the forced pending
// flags make the supervisor install routes and DNS configuration again.
func TestReapplyHostAppliesUnchangedPlan(t *testing.T) {
	s, host, dns := newReapplyTestSupervisor(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reconcileLocked(); err != nil {
		t.Fatal(err)
	}
	hostBefore, dnsBefore := host.configures, dns.configures
	if hostBefore == 0 || dnsBefore == 0 {
		t.Fatalf("initial reconcile applied host=%d dns=%d, want both applied", hostBefore, dnsBefore)
	}
	if err := s.reconcileLocked(); err != nil {
		t.Fatal(err)
	}
	if host.configures != hostBefore || dns.configures != dnsBefore {
		t.Fatalf("unchanged plan was applied again: host=%d dns=%d", host.configures, dns.configures)
	}
	if err := s.reapplyHostLocked(); err != nil {
		t.Fatal(err)
	}
	if host.configures != hostBefore+1 || dns.configures != dnsBefore+1 {
		t.Fatalf("reapply applied host=%d dns=%d, want %d and %d", host.configures, dns.configures, hostBefore+1, dnsBefore+1)
	}
	if s.planPending.Mapping || s.planPending.DNS {
		t.Fatalf("pending outputs after successful reapply: %+v", s.planPending)
	}
}

func TestReapplyHostSkipsWhenDownOrWithoutHost(t *testing.T) {
	s, host, dns := newReapplyTestSupervisor(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Down = true
	if err := s.reapplyHostLocked(); err != nil {
		t.Fatal(err)
	}
	s.st.Down = false
	s.host = nil
	if err := s.reapplyHostLocked(); err != nil {
		t.Fatal(err)
	}
	if host.configures != 0 || dns.configures != 0 {
		t.Fatalf("applied host=%d dns=%d while down or without host", host.configures, dns.configures)
	}
}

func TestNotifyNetworkChangedDoesNotBlock(t *testing.T) {
	s, _, _ := newReapplyTestSupervisor(t)
	for i := 0; i < 10; i++ {
		s.notifyNetworkChanged()
	}
	if got := len(s.networkChanged); got != 1 {
		t.Fatalf("queued notifications = %d, want 1", got)
	}
}
