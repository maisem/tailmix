//go:build darwin

package main

import (
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
)

func init() {
	startNetworkChangeWatcher = watchDarwinNetwork
}

// watchDarwinNetwork reports host network changes. macOS can drop or hide the
// routes and resolver entries that tailmixd installed when the uplink changes,
// for example on a Wi-Fi switch, while the tunnels themselves keep running.
func watchDarwinNetwork(notify func()) (func(), error) {
	bus := eventbus.New()
	mon, err := netmon.New(bus, logger.Discard)
	if err != nil {
		bus.Close()
		return nil, err
	}
	unregister := mon.RegisterChangeCallback(func(delta *netmon.ChangeDelta) {
		if relevantNetworkChange(delta) {
			notify()
		}
	})
	mon.Start()
	return func() {
		unregister()
		_ = mon.Close()
		bus.Close()
	}, nil
}
