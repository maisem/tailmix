package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/maisem/tailmix/controlapi"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/state"
)

// publishEventsLocked compares only already-observed state; it never fetches or
// polls an engine. Keep the fingerprint internal and publish only a revision.
func (s *supervisor) publishEventsLocked() {
	type observedProfile struct {
		Status tailmixprofile.Status
		Fresh  bool
	}
	statuses := make(map[string]observedProfile, len(s.runtimes))
	for id, managed := range s.runtimes {
		statuses[id] = observedProfile{managed.status, managed.statusFresh}
	}
	hash := sha256.New()
	// These concrete state/status types are JSON-encodable. Encoding directly
	// into the hash avoids retaining another copy of their contents.
	_ = json.NewEncoder(hash).Encode(struct {
		State          state.State
		Statuses       map[string]observedProfile
		Errors         map[string]string
		ReconcileError string
	}{s.st, statuses, s.lastErrors, s.reconcileErr})
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	if s.eventChanged != nil && digest == s.eventDigest {
		return
	}
	s.eventDigest = digest
	s.invalidateEventsLocked()
}

func (s *supervisor) invalidateEventsLocked() {
	s.eventRevision++
	if s.eventChanged != nil {
		close(s.eventChanged)
	}
	s.eventChanged = make(chan struct{})
}

func (s *supervisor) WatchEvents(ctx context.Context, emit func(controlapi.Event) error) error {
	s.mu.Lock()
	s.publishEventsLocked()
	s.mu.Unlock()
	for {
		s.mu.Lock()
		event := controlapi.Event{Revision: s.eventRevision}
		changed := s.eventChanged
		s.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(event); err != nil {
			return err
		}
		// Capturing the wakeup and revision under the same lock, before emit,
		// leaves no gap even when changes happen during the initial write.
		// Closed channels coalesce arbitrarily many updates for slow readers.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

var _ controlapi.EventBackend = (*supervisor)(nil)
