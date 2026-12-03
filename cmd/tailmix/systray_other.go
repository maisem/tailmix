//go:build !linux

package main

// runProfileSystray is nil where Tailscale has no systray command, so
// "tailmix ts systray" reaches the upstream CLI, which reports the error.
var runProfileSystray systrayRunner
