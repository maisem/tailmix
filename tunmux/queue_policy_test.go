package tunmux

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/maisem/tailmix/packetmap"
)

type closeRecorder struct {
	*ChanTUN
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return c.ChanTUN.Close()
}

// A profile that stops reading must not wedge shutdown: the host reader is
// blocked handing it a packet when Run is canceled.
func TestRunReturnsWhenCanceledWithFullProfileQueue(t *testing.T) {
	hostNAT := netip.MustParseAddr("10.250.0.10")
	effectivePeer := netip.MustParseAddr("100.127.0.1")
	table := packetmap.Table{
		Destinations: new(bart.Table[packetmap.Destination]),
		Sources: map[packetmap.SourceKey]packetmap.Source{
			{ProfileID: "work"}: {HostIP: hostNAT, CanonicalIP: netip.MustParseAddr("100.65.0.10")},
		},
	}
	table.Destinations.Insert(netip.PrefixFrom(effectivePeer, 32), packetmap.Destination{ProfileID: "work", CanonicalIP: netip.MustParseAddr("100.64.0.1")})
	host := &closeRecorder{ChanTUN: NewChanTUN("host", 1)}
	work := NewChanTUNWithQueueSize("work", 1, 1)
	defer work.Close()
	mux := NewMux(host, map[string]*ChanTUN{"work": work}, packetmap.New(table), nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- mux.Run(ctx, host) }()
	injectTestOutbound(t, host.ChanTUN, testUDP(hostNAT, effectivePeer))
	injectTestOutbound(t, host.ChanTUN, testUDP(hostNAT, effectivePeer))
	for deadline := time.Now().Add(5 * time.Second); len(work.outbound[0]) != 1 || len(host.outbound[0]) != 0; {
		if time.Now().After(deadline) {
			t.Fatal("host packets were not forwarded to the profile queue")
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	if !host.closed.Load() {
		t.Fatal("Run returned without closing the host owner")
	}
	if err := mux.AddProfile("home", NewChanTUN("home", 1)); err == nil {
		t.Fatal("AddProfile succeeded after Run stopped")
	}
}
