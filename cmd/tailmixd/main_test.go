package main

import (
	"bytes"
	"context"
	"flag"
	"path/filepath"
	"testing"

	"github.com/maisem/tailmix/state"
	tailmixversion "github.com/maisem/tailmix/version"
)

func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--version"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	want := tailmixversion.GetMeta().Format("tailmixd") + "\n"
	if got := stdout.String(); got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Fatalf("version stderr = %q, want empty", got)
	}
}

func TestParseProfileSpecUsesMagicDNSSuffixAndAuthKeyEnv(t *testing.T) {
	got, err := parseProfileSpec("id=work,dir=/tmp/work,suffix=example.ts.net,auth-key-env=WORK_AUTHKEY")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "work" || got.Alias != "work" {
		t.Fatalf("profile identity = id %q alias %q, want work/work", got.ID, got.Alias)
	}
	if got.Dir != "/tmp/work" {
		t.Fatalf("profile storage dir = %q", got.Dir)
	}
	if got.MagicDNSSuffix != "example.ts.net" || got.AuthKeyEnv != "WORK_AUTHKEY" {
		t.Fatalf("profile routing/login config = suffix %q auth env %q", got.MagicDNSSuffix, got.AuthKeyEnv)
	}
}

func TestParseProfileSpecRejectsHostname(t *testing.T) {
	if _, err := parseProfileSpec("id=work,hostname=tailmix-work"); err == nil {
		t.Fatal("removed hostname field unexpectedly accepted")
	}
}

func TestParseProfileSpecRejectsLegacyControlURL(t *testing.T) {
	if _, err := parseProfileSpec("id=work,control-url=https://headscale.example.com"); err == nil {
		t.Fatal("legacy control-url field unexpectedly accepted")
	}
}

func TestRegisterProfileFlagsAcceptsLongAndShortOptions(t *testing.T) {
	var profiles profileFlag
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	registerProfileFlags(fs, &profiles)
	if err := fs.Parse([]string{"--profile", "id=work", "-p", "id=home"}); err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 || profiles[0].ID != "work" || profiles[1].ID != "home" {
		t.Fatalf("profiles = %+v", profiles)
	}
}

func TestResolveProfilesMergesFlagsWithPersistentState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	got, err := resolveProfiles(state.State{
		Profiles: []state.Profile{{
			ID:             "work",
			Alias:          "old",
			StateDir:       "/var/lib/tailmix/work",
			MagicDNSSuffix: "old.ts.net",
		}},
	}, []profileSpec{{
		ID:             "work",
		Alias:          "work",
		MagicDNSSuffix: "new.ts.net",
		AuthKeyEnv:     "WORK_AUTHKEY",
	}, {
		ID: "home",
	}}, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("profile count = %d, want 2", len(got))
	}
	work := got[1]
	if got[0].State.ID == "work" {
		work = got[0]
	}
	if work.State.Alias != "work" || work.State.StateDir != "/var/lib/tailmix/work" {
		t.Fatalf("merged work profile = %+v", work.State)
	}
	if work.State.MagicDNSSuffix != "new.ts.net" || work.AuthKeyEnv != "WORK_AUTHKEY" {
		t.Fatalf("work routing/login config = %+v auth=%q", work.State, work.AuthKeyEnv)
	}
	home := got[0]
	if home.State.ID != "home" {
		home = got[1]
	}
	if home.State.Alias != "home" || home.State.StateDir == "" {
		t.Fatalf("defaulted home profile = %+v", home.State)
	}
}
