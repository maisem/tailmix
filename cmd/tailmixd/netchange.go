package main

import (
	"time"

	"tailscale.com/net/netmon"
)

// networkChangeDebounce is how long the host network must stay quiet after a
// change before tailmixd re-applies its host routes and DNS configuration. A
// Wi-Fi switch produces a burst of link, address and route events, and the OS
// is still rewriting its own routing and resolver state during that burst.
const networkChangeDebounce = 2 * time.Second

// reapplyBackoff lists the waits before each retry of a failed re-apply: up to
// len(reapplyBackoff)+1 attempts per network change. It is a variable so tests
// can shorten it.
var reapplyBackoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

// startNetworkChangeWatcher calls notify whenever the host network changed in
// a way that can leave the OS routing table or resolver state out of step with
// what tailmixd installed. notify must not block. The returned function stops
// the watcher. A nil function means this platform has no watcher.
var startNetworkChangeWatcher func(notify func()) (stop func(), err error)

// relevantNetworkChange reports whether delta can invalidate host state that
// tailmixd installed earlier: a different default interface, changed
// addresses, IPv4/IPv6 availability, or a wake from sleep.
func relevantNetworkChange(delta *netmon.ChangeDelta) bool {
	if delta == nil || delta.IsInitialState {
		return false
	}
	return delta.DefaultInterfaceChanged ||
		delta.InterfaceIPsChanged ||
		delta.AvailableProtocolsChanged ||
		delta.TimeJumped()
}
