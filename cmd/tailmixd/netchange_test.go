package main

import (
	"bytes"
	"errors"
	"strings"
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
	// failures is the number of Configure calls that fail before one succeeds.
	failures int
}

func (h *countingHost) Device() tun.Device { return nil }
func (h *countingHost) Name() string       { return "utun42" }
func (h *countingHost) Close() error       { return nil }
func (h *countingHost) Configure(hosttun.Config) error {
	h.configures++
	if h.failures > 0 {
		h.failures--
		return errors.New("verify failed")
	}
	return nil
}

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
	if applied, err := s.reapplyHostLocked(); !applied || err != nil {
		t.Fatalf("reapply = %v, %v", applied, err)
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
	if applied, err := s.reapplyHostLocked(); applied || err != nil {
		t.Fatalf("reapply while down = %v, %v", applied, err)
	}
	s.st.Down = false
	s.host = nil
	if applied, err := s.reapplyHostLocked(); applied || err != nil {
		t.Fatalf("reapply without host = %v, %v", applied, err)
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

func setReapplyBackoff(t *testing.T, waits ...time.Duration) {
	t.Helper()
	old := reapplyBackoff
	reapplyBackoff = waits
	t.Cleanup(func() { reapplyBackoff = old })
}

// reapplyUntilDone runs attempts the way the Run loop does and returns the
// waits it was asked to sleep and the number of attempts made.
func reapplyUntilDone(s *supervisor) (waits []time.Duration, attempts int) {
	for {
		attempts++
		wait, retry := s.reapplyStep(attempts)
		if !retry {
			return waits, attempts
		}
		waits = append(waits, wait)
	}
}

func TestReapplyStepRetriesUntilSuccess(t *testing.T) {
	setReapplyBackoff(t, time.Second, 2*time.Second, 4*time.Second, 8*time.Second)
	s, host, _ := newReapplyTestSupervisor(t)
	var stderr bytes.Buffer
	s.cfg.Stderr = &stderr
	host.failures = 2
	waits, attempts := reapplyUntilDone(s)
	if attempts != 3 || len(waits) != 2 || waits[0] != time.Second || waits[1] != 2*time.Second {
		t.Fatalf("attempts = %d, waits = %v, want 3 attempts after 1s and 2s", attempts, waits)
	}
	if host.configures != 3 {
		t.Fatalf("Configure calls = %d, want 3", host.configures)
	}
	out := stderr.String()
	if !strings.Contains(out, "reapplied after attempt 3") || strings.Contains(out, "verify failed") {
		t.Fatalf("log = %q, want only the info line", out)
	}
}

func TestReapplyStepLogsSuccessOnFirstAttempt(t *testing.T) {
	s, _, _ := newReapplyTestSupervisor(t)
	var stderr bytes.Buffer
	s.cfg.Stderr = &stderr
	if _, attempts := reapplyUntilDone(s); attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
	out := stderr.String()
	if !strings.Contains(out, " network change: reapplied after attempt 1\n") || out[4] != '-' {
		t.Fatalf("log = %q, want a timestamped success line", out)
	}
}

// A failed initial apply must not stop the daemon. It stays up, reports the
// error and schedules the same retry as after a network change.
func TestReconcileAtStartKeepsRunningWhenApplyFails(t *testing.T) {
	s, host, _ := newReapplyTestSupervisor(t)
	var stderr bytes.Buffer
	s.cfg.Stderr = &stderr
	host.failures = 1
	s.mu.Lock()
	s.reconcileAtStartLocked()
	reconcileErr := s.reconcileErr
	s.mu.Unlock()
	if !strings.Contains(reconcileErr, "verify failed") {
		t.Fatalf("reconcile error = %q, want the apply failure", reconcileErr)
	}
	if !strings.Contains(stderr.String(), "running degraded") {
		t.Fatalf("log = %q, want a degraded notice", stderr.String())
	}
	if len(s.networkChanged) != 1 {
		t.Fatal("no retry was scheduled")
	}
	if _, attempts := reapplyUntilDone(s); attempts != 1 {
		t.Fatalf("retry attempts = %d, want the first to succeed", attempts)
	}
	if s.reconcileErr != "" {
		t.Fatalf("reconcile error after recovery = %q", s.reconcileErr)
	}
}

func TestReconcileAtStartQuietOnSuccess(t *testing.T) {
	s, _, _ := newReapplyTestSupervisor(t)
	var stderr bytes.Buffer
	s.cfg.Stderr = &stderr
	s.mu.Lock()
	s.reconcileAtStartLocked()
	s.mu.Unlock()
	if stderr.Len() != 0 || len(s.networkChanged) != 0 {
		t.Fatalf("log = %q, queued = %d, want none", stderr.String(), len(s.networkChanged))
	}
}

func TestReapplyStepGivesUpAndLogsOnlyTheFinalError(t *testing.T) {
	setReapplyBackoff(t, time.Second, 2*time.Second, 4*time.Second, 8*time.Second)
	s, host, _ := newReapplyTestSupervisor(t)
	var stderr bytes.Buffer
	s.cfg.Stderr = &stderr
	host.failures = 100
	waits, attempts := reapplyUntilDone(s)
	if attempts != 5 || len(waits) != 4 || waits[3] != 8*time.Second {
		t.Fatalf("attempts = %d, waits = %v, want 5 attempts and 4 waits ending at 8s", attempts, waits)
	}
	out := stderr.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, "failed after 5 attempts: ") || !strings.Contains(out, "verify failed") {
		t.Fatalf("log = %q, want one final error line", out)
	}
	if line := strings.SplitN(out, " ", 2)[0]; len(line) < len("2006-01-02T15:04:05Z") || line[4] != '-' {
		t.Fatalf("log line %q does not start with a timestamp", out)
	}
}

func TestReapplyStepStopsRetryingWhenDaemonGoesDown(t *testing.T) {
	setReapplyBackoff(t, time.Second, 2*time.Second)
	s, host, _ := newReapplyTestSupervisor(t)
	var stderr bytes.Buffer
	s.cfg.Stderr = &stderr
	host.failures = 100
	if _, retry := s.reapplyStep(1); !retry {
		t.Fatal("failed attempt was not scheduled for retry")
	}
	s.mu.Lock()
	s.st.Down = true
	s.mu.Unlock()
	before := host.configures
	if _, retry := s.reapplyStep(2); retry {
		t.Fatal("retry scheduled while the daemon is down")
	}
	if host.configures != before || stderr.Len() != 0 {
		t.Fatalf("down daemon applied host=%d more times, log %q", host.configures-before, stderr.String())
	}
}
