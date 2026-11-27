package main

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/maisem/tailmix/controlapi"
	"github.com/maisem/tailmix/operator"
	"tailscale.com/safesocket"
)

type controlServerTestBackend struct {
	controlapi.Backend
	addCalls int
}

func (b *controlServerTestBackend) ListProfiles(context.Context, bool) (controlapi.Profiles, error) {
	return controlapi.Profiles{Profiles: []controlapi.Profile{{Name: "work"}}}, nil
}

func (b *controlServerTestBackend) AddProfile(_ context.Context, request controlapi.AddProfileRequest) (controlapi.Profile, error) {
	b.addCalls++
	return controlapi.Profile{Name: request.Name}, nil
}

func TestControlServerOperators(t *testing.T) {
	if !safesocket.PlatformUsesPeerCreds() {
		t.Skip("platform does not support Unix peer credentials")
	}
	if os.Geteuid() == 0 {
		t.Skip("root is always an operator")
	}
	tests := []struct {
		name      string
		operators []string
		wantAdd   bool
	}{
		{name: "no operators", wantAdd: false},
		{name: "other user", operators: []string{"uid:4000000000"}, wantAdd: false},
		{name: "caller uid", operators: []string{fmt.Sprintf("uid:%d", os.Getuid())}, wantAdd: true},
		{name: "caller group", operators: []string{fmt.Sprintf("gid:%d", os.Getgid())}, wantAdd: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ops, err := operator.Parse(test.operators)
			if err != nil {
				t.Fatal(err)
			}
			socketDir, err := os.MkdirTemp("/tmp", "tailmix-control-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			backend := &controlServerTestBackend{}
			server, err := startControlServer(ctx, socketDir, ops, backend)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			client := controlapi.NewClient(socketDir)
			if _, err := client.Profiles(ctx, false); err != nil {
				t.Fatalf("anyone may read: %v", err)
			}
			_, err = client.AddProfile(ctx, controlapi.AddProfileRequest{Name: "home"})
			if test.wantAdd {
				if err != nil || backend.addCalls != 1 {
					t.Fatalf("operator mutation: err=%v calls=%d", err, backend.addCalls)
				}
				return
			}
			apiErr, ok := err.(*controlapi.Error)
			if !ok || apiErr.Code != "permission_denied" || backend.addCalls != 0 {
				t.Fatalf("non-operator mutation: err=%v calls=%d, want permission_denied", err, backend.addCalls)
			}
		})
	}
}
