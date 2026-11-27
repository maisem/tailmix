package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maisem/tailmix/controlapi"
	"github.com/maisem/tailmix/state"
	"tailscale.com/safesocket"
)

// operatorTestBackend serves the operator list from a real supervisor and
// records profile additions instead of starting profiles.
type operatorTestBackend struct {
	*supervisor
	addCalls int
}

func (b *operatorTestBackend) ListProfiles(context.Context, bool) (controlapi.Profiles, error) {
	return controlapi.Profiles{Profiles: []controlapi.Profile{{Name: "work"}}}, nil
}

func (b *operatorTestBackend) AddProfile(_ context.Context, request controlapi.AddProfileRequest) (controlapi.Profile, error) {
	b.addCalls++
	return controlapi.Profile{Name: request.Name}, nil
}

// startOperatorTestDaemon starts a control socket backed by a supervisor that
// loads its state from statePath, as tailmixd does at startup.
func startOperatorTestDaemon(t *testing.T, statePath string, stderr *bytes.Buffer) (*operatorTestBackend, *controlapi.Client) {
	t.Helper()
	store := state.NewJSONStore(statePath)
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	backend := &operatorTestBackend{supervisor: newSupervisor(store, st, nil, daemonConfig{Stderr: stderr})}
	socketDir, err := os.MkdirTemp("/tmp", "tailmix-control-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	ctx, cancel := context.WithCancel(context.Background())
	server, err := startControlServer(ctx, socketDir, &backend.operators, backend)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = server.Close()
	})
	return backend, controlapi.NewClient(socketDir)
}

func wantPermissionDenied(t *testing.T, what string, err error) {
	t.Helper()
	var apiErr *controlapi.Error
	if !errors.As(err, &apiErr) || apiErr.Code != "permission_denied" {
		t.Fatalf("%s: err = %v, want permission_denied", what, err)
	}
}

func TestControlServerOperators(t *testing.T) {
	if !safesocket.PlatformUsesPeerCreds() {
		t.Skip("platform does not support Unix peer credentials")
	}
	if os.Geteuid() == 0 {
		t.Skip("root is always an operator")
	}
	ctx := context.Background()
	me := fmt.Sprintf("uid:%d", os.Getuid())
	statePath := filepath.Join(t.TempDir(), "state.json")
	backend, client := startOperatorTestDaemon(t, statePath, new(bytes.Buffer))

	if _, err := client.Profiles(ctx, false); err != nil {
		t.Fatalf("anyone may read: %v", err)
	}
	_, err := client.AddProfile(ctx, controlapi.AddProfileRequest{Name: "home"})
	wantPermissionDenied(t, "mutation before becoming an operator", err)
	_, err = client.PatchOperators(ctx, controlapi.PatchOperatorsRequest{Add: []string{me}})
	wantPermissionDenied(t, "non-root adding itself as operator", err)

	// The control socket only lets root reach these methods; the test runs
	// unprivileged, so it plays root by calling the backend directly.
	_, err = backend.PatchOperators(ctx, controlapi.PatchOperatorsRequest{Add: []string{me, "tailmix-no-such-user"}})
	var apiErr *controlapi.Error
	if !errors.As(err, &apiErr) || apiErr.Code != "invalid_request" {
		t.Fatalf("adding an unknown user: err = %v, want invalid_request", err)
	}
	if _, err := client.AddProfile(ctx, controlapi.AddProfileRequest{Name: "home"}); err == nil {
		t.Fatal("a rejected operator change still granted access")
	}
	if _, err := backend.PatchOperators(ctx, controlapi.PatchOperatorsRequest{Add: []string{me, " " + me}}); err != nil {
		t.Fatal(err)
	}

	if _, err := client.AddProfile(ctx, controlapi.AddProfileRequest{Name: "home"}); err != nil || backend.addCalls != 1 {
		t.Fatalf("operator mutation without restart: err=%v calls=%d", err, backend.addCalls)
	}
	_, err = client.ClearOperators(ctx)
	wantPermissionDenied(t, "operator clearing the operator list", err)
	got, err := client.Operators(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Operators, ",") != me {
		t.Fatalf("operators = %q, want only %q", got.Operators, me)
	}

	// A user deleted while the daemon was down must not stop it or revoke
	// the remaining operators.
	store := state.NewJSONStore(statePath)
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.Operators = append([]string{"tailmix-deleted-user"}, st.Operators...)
	if err := store.Save(st); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	restarted, client := startOperatorTestDaemon(t, statePath, &stderr)
	if _, err := client.AddProfile(ctx, controlapi.AddProfileRequest{Name: "home"}); err != nil || restarted.addCalls != 1 {
		t.Fatalf("operator mutation after restart: err=%v calls=%d", err, restarted.addCalls)
	}
	if !strings.Contains(stderr.String(), "operator entry 1 no longer resolves") ||
		strings.Contains(stderr.String(), "tailmix-deleted-user") {
		t.Fatalf("startup log = %q, want the stale entry reported by position only", stderr.String())
	}
}
