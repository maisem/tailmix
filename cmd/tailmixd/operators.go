package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/maisem/tailmix/controlapi"
	"github.com/maisem/tailmix/operator"
	"github.com/maisem/tailmix/state"
)

// loadOperators makes the operators stored in st take effect. A stored entry
// that no longer resolves, such as a deleted user, is skipped but kept in
// state so it applies again if the name comes back.
func (s *supervisor) loadOperators(st state.State) {
	set, skipped := operator.ParseValid(st.Operators)
	for _, i := range skipped {
		// The spec names a user or group, so it is not logged.
		fmt.Fprintf(s.cfg.Stderr, "operator entry %d no longer resolves; ignoring it\n", i+1)
	}
	s.operators.Store(set)
}

func (s *supervisor) Operators(context.Context) (controlapi.Operators, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return operatorsResult(s.st), nil
}

func (s *supervisor) PatchOperators(_ context.Context, request controlapi.PatchOperatorsRequest) (controlapi.Operators, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	add, err := validOperatorSpecs(request.Add)
	if err != nil {
		return controlapi.Operators{}, err
	}
	remove := map[string]bool{}
	for _, spec := range request.Remove {
		remove[strings.TrimSpace(spec)] = true
	}
	next := state.Clone(s.st)
	next.Operators = next.Operators[:0]
	for _, spec := range s.st.Operators {
		if !remove[spec] {
			next.Operators = append(next.Operators, spec)
		}
	}
	next.Operators = append(next.Operators, add...)
	return s.commitOperatorsLocked(next)
}

func (s *supervisor) ReplaceOperators(_ context.Context, request controlapi.ReplaceOperatorsRequest) (controlapi.Operators, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	specs, err := validOperatorSpecs(request.Operators)
	if err != nil {
		return controlapi.Operators{}, err
	}
	next := state.Clone(s.st)
	next.Operators = specs
	return s.commitOperatorsLocked(next)
}

func (s *supervisor) ClearOperators(context.Context) (controlapi.Operators, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := state.Clone(s.st)
	next.Operators = nil
	return s.commitOperatorsLocked(next)
}

func (s *supervisor) commitOperatorsLocked(next state.State) (controlapi.Operators, error) {
	state.Normalize(&next)
	if err := s.store.Save(next); err != nil {
		return controlapi.Operators{}, err
	}
	s.st = next
	set, _ := operator.ParseValid(next.Operators)
	s.operators.Store(set)
	return operatorsResult(s.st), nil
}

// validOperatorSpecs trims specs and checks that each resolves now, so a typo
// is reported instead of saved as an entry that matches nobody.
func validOperatorSpecs(specs []string) ([]string, error) {
	out := make([]string, 0, len(specs))
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if _, err := operator.Parse([]string{spec}); err != nil {
			return nil, controlapi.NewError("invalid_request", "%v", err)
		}
		out = append(out, spec)
	}
	return out, nil
}

func operatorsResult(st state.State) controlapi.Operators {
	return controlapi.Operators{Operators: append([]string{}, st.Operators...)}
}
