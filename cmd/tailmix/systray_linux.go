//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/maisem/tailmix/systray"
	"tailscale.com/client/local"
)

// runProfileSystray runs tailmix's systray fork for one profile in place of
// the upstream "tailscale systray" command, so that each profile's tray item
// names its profile.
func runProfileSystray(_ context.Context, socketPath, profileName string, args []string, deps dependencies) error {
	fs := flag.NewFlagSet("systray", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	theme := fs.String("theme", "dark", "color theme for Tailscale icon: dark, dark:nobg, light, light:nobg")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(deps.stdout, systrayHelp)
			return nil
		}
		return usageError{err.Error()}
	}
	if fs.NArg() != 0 {
		return usageError{"unexpected systray arguments: " + strings.Join(fs.Args(), " ")}
	}
	systray.SetTheme(*theme)
	menu := &systray.Menu{Label: profileName}
	menu.Run(&local.Client{Socket: socketPath, UseSocketOnly: true})
	return nil
}

const systrayHelp = `Usage:
  tailmix ts [--profile <profile>] systray [--theme <theme>]

Run a systray application to manage one Tailscale profile. The tray item's
title names the profile.

Options:
  --theme <theme>   Color theme for the Tailscale icon: dark, dark:nobg,
                    light, light:nobg (default "dark")
`
