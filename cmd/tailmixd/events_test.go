package main

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/maisem/tailmix/controlapi"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
)

func TestEventsInitialGapFreeCoalescing(t *testing.T) {
	s := newLifecycleTestSupervisor(t, state.State{})
	stop := errors.New("stop")
	var revisions []uint64
	err := s.WatchEvents(context.Background(), func(event controlapi.Event) error {
		revisions = append(revisions, event.Revision)
		if len(revisions) == 2 {
			return stop
		}
		// Changes during the initial write must not disappear. No subscriber
		// lock is held and no queue grows, even with a stalled consumer.
		s.mu.Lock()
		defer s.mu.Unlock()
		for i := range 1000 {
			s.st.SearchDomains = []string{strconv.Itoa(i)}
			s.publishEventsLocked()
		}
		return nil
	})
	if !errors.Is(err, stop) || len(revisions) != 2 || revisions[1] != revisions[0]+1000 {
		t.Fatalf("WatchEvents = %v, revisions = %v", err, revisions)
	}
}

func TestEventsIndependentSubscribersAndCancellation(t *testing.T) {
	s := newLifecycleTestSupervisor(t, state.State{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{}, 8)
	changed := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			initial := true
			err := s.WatchEvents(ctx, func(controlapi.Event) error {
				if initial {
					initial = false
					ready <- struct{}{}
				} else {
					changed <- struct{}{}
				}
				return nil
			})
			if !errors.Is(err, context.Canceled) {
				t.Errorf("watch error = %v", err)
			}
		})
	}
	for range 8 {
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			t.Fatal("missing initial event")
		}
	}
	s.mu.Lock()
	s.st.Down = true
	s.publishEventsLocked()
	s.mu.Unlock()
	for range 8 {
		select {
		case <-changed:
		case <-time.After(5 * time.Second):
			t.Fatal("missing invalidation")
		}
	}
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watchers did not cancel")
	}
}

func TestEventsProfileAndPolicyMutations(t *testing.T) {
	s := newLifecycleTestSupervisor(t, state.State{
		SyntheticPool: "100.127.0.0/24", SyntheticPoolV6: "fd6d:6e65:7400::/56",
	})
	s.publishEventsLocked()
	ctx := context.Background()
	assertChange := func(action func() error) {
		t.Helper()
		before := s.eventRevision
		if err := action(); err != nil {
			t.Fatal(err)
		}
		if s.eventRevision <= before {
			t.Fatal("mutation did not invalidate reads")
		}
	}
	assertChange(func() error {
		_, err := s.AddProfile(ctx, controlapi.AddProfileRequest{Name: "example", Disabled: true})
		return err
	})
	name := "renamed"
	assertChange(func() error {
		_, err := s.PatchProfile(ctx, "example", controlapi.PatchProfileRequest{Name: &name})
		return err
	})
	assertChange(func() error {
		_, err := s.ReplaceSearchDomains(ctx, controlapi.ReplaceSearchDomainsRequest{Desired: []string{"example.test"}})
		return err
	})
	before := s.eventRevision
	if _, err := s.SetProfileEnabled(ctx, name, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListProfiles(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Status(ctx); err != nil {
		t.Fatal(err)
	}
	s.publishEventsLocked()
	if s.eventRevision != before {
		t.Fatal("unchanged mutation or reads advanced revision")
	}
	assertChange(func() error {
		_, err := s.RemoveProfile(ctx, name, false)
		return err
	})
	assertChange(func() error {
		_, err := s.SetDaemonUp(ctx, false)
		return err
	})
}

func TestEventsTopologyAndPreferences(t *testing.T) {
	st := state.State{
		SyntheticPool: "100.127.0.0/24", SyntheticPoolV6: "fd6d:6e65:7400::/56",
		Profiles: []state.Profile{{ID: "p_example", Name: "example"}},
	}
	s := newLifecycleTestSupervisor(t, st)
	engine := &exitPreferenceEngine{status: tailmixprofile.Status{
		ProfileID: "p_example", BackendState: "Running", RouteAll: true,
		SelfIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		Peers: []tailmixprofile.PeerStatus{{
			NodeID: "node", DNSName: "peer.example.test", Online: true,
			ExitNodeOption: true, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")},
			SSHHostKeys: []string{"ssh-ed25519 example"},
		}},
	}}
	s.runtimes["p_example"] = &managedProfile{runtime: runtimeProfile{Engine: engine}}
	s.mu.Lock()
	err := s.reconcileLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, action := range []struct {
		name string
		do   func() error
	}{
		{"exit-node", func() error {
			_, err := s.SetExitNode(ctx, controlapi.SetExitNodeRequest{ProfileName: "example", Peer: "node"})
			return err
		}},
		{"clear-exit-node", func() error { _, err := s.ClearExitNode(ctx); return err }},
		{"online", func() error { engine.status.Peers[0].Online = false; return nil }},
		{"host-key", func() error { engine.status.Peers[0].SSHHostKeys = []string{"ssh-ed25519 rotated"}; return nil }},
		{"preferences", func() error { engine.status.ShieldsUp = true; return nil }},
		{"state", func() error { engine.status.BackendState = "NeedsLogin"; return nil }},
		{"peer-removal", func() error { engine.status.Peers = nil; return nil }},
	} {
		t.Run(action.name, func(t *testing.T) {
			before := s.eventRevision
			if err := action.do(); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			err := s.reconcileLocked()
			s.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if s.eventRevision <= before {
				t.Fatal("observed update did not invalidate")
			}
		})
	}
}

func TestEventsBackendNotificationIsAuthoritative(t *testing.T) {
	s := newLifecycleTestSupervisor(t, state.State{
		SyntheticPool: "100.127.0.0/24", SyntheticPoolV6: "fd6d:6e65:7400::/56",
		Profiles: []state.Profile{{ID: "p_example", Name: "example"}},
	})
	engine := &lifecycleEngine{status: tailmixprofile.Status{
		ProfileID: "p_example", BackendState: "Running", RouteAll: true,
	}}
	s.runtimes["p_example"] = &managedProfile{runtime: runtimeProfile{Engine: engine}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reconcileLocked(); err != nil {
		t.Fatal(err)
	}
	digest := s.eventDigest
	for range 3 {
		before := s.eventRevision
		s.observeRuntimeUpdateLocked(runtimeUpdate{profileID: "p_example"})
		if s.eventDigest != digest {
			t.Fatal("test requires an unchanged aggregate projection")
		}
		if s.eventRevision <= before {
			t.Fatal("backend notification was suppressed by aggregate equality")
		}
	}
}

type retryEventEngine struct {
	lifecycleEngine
	attempts int
}

func (e *retryEventEngine) WatchUpdates(ctx context.Context, notify func()) error {
	e.attempts++
	if e.attempts == 1 {
		return errors.New("watch disconnected")
	}
	notify()
	<-ctx.Done()
	return nil
}

func TestEventSourceReconnectAndCancellation(t *testing.T) {
	s := newLifecycleTestSupervisor(t, state.State{})
	engine := &retryEventEngine{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watchProfile(ctx, "p_example", engine)
	}()
	for _, wantErr := range []bool{true, false} {
		select {
		case update := <-s.updates:
			if (update.err != nil) != wantErr {
				t.Fatalf("watch update error = %v, want error %v", update.err, wantErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("watch source did not reconnect")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watch source did not cancel")
	}
	if engine.attempts != 2 {
		t.Fatalf("watch attempts = %d, want 2", engine.attempts)
	}
}
