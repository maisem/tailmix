package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type forwardingEngine struct {
	networkDialer
	blockedRootDNS
}

func TestForwardersReuseReplaceAndRollback(t *testing.T) {
	var forwarders Forwarders
	defer forwarders.Close()
	engine := &forwardingEngine{}
	lookup := func(string) ProfileDialer { return engine }
	cfg := LiveConfig{Routes: []Route{
		{Suffix: "one.example", ProfileID: "work", ProfileDNS: true},
		{Suffix: "two.example", ProfileID: "work", ProfileDNS: true},
	}}
	var installed LiveConfig
	apply := func(cfg LiveConfig) error { installed = cfg; return nil }
	configure := func() {
		t.Helper()
		if err := forwarders.Configure(t.Context(), cfg, lookup, apply); err != nil {
			t.Fatal(err)
		}
	}
	configure()
	original := installed.Routes[0].Resolvers[0].Addr
	if installed.Routes[1].Resolvers[0].Addr != original {
		t.Fatal("identical profile routes opened separate endpoints")
	}
	if cfg.Routes[0].Resolvers != nil {
		t.Fatal("Configure mutated the caller's plan")
	}
	configure()
	if installed.Routes[0].Resolvers[0].Addr != original {
		t.Fatal("unchanged reconcile replaced endpoint")
	}

	// A restarted engine must not inherit a listener using the previous engine.
	engine = &forwardingEngine{}
	sentinel := errors.New("host rejected DNS settings")
	var rejected string
	err := forwarders.Configure(t.Context(), cfg, lookup, func(next LiveConfig) error {
		rejected = next.Routes[0].Resolvers[0].Addr
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Configure error = %v", err)
	}
	assertEndpointClosed(t, rejected)
	queryForwarderEndpoint(t, "tcp", original)
	configure()
	replacement := installed.Routes[0].Resolvers[0].Addr
	if replacement == original {
		t.Fatal("restarted profile retained old engine endpoint")
	}
	assertEndpointClosed(t, original)
	queryForwarderEndpoint(t, "tcp", replacement)
	queryForwarderEndpoint(t, "udp", replacement)

	// Failure partway through preparation must leave the installed set alive.
	partial := LiveConfig{Routes: []Route{
		{Suffix: "."},
		{Suffix: "missing.example", ProfileID: "missing", ProfileDNS: true},
	}}
	if err := forwarders.Configure(t.Context(), partial, func(string) ProfileDialer { return nil }, apply); err == nil {
		t.Fatal("unavailable profile accepted")
	}
	queryForwarderEndpoint(t, "tcp", replacement)
	if err := forwarders.Configure(t.Context(), LiveConfig{}, lookup, apply); err != nil {
		t.Fatal(err)
	}
	assertEndpointClosed(t, replacement)
}

func TestForwardersUnavailableRootFailsClosed(t *testing.T) {
	var forwarders Forwarders
	defer forwarders.Close()
	var endpoint string
	err := forwarders.Configure(t.Context(), LiveConfig{Routes: []Route{{Suffix: "."}}}, func(string) ProfileDialer { return nil }, func(cfg LiveConfig) error {
		endpoint = cfg.Routes[0].Resolvers[0].Addr
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp", "tcp"} {
		queryForwarderEndpoint(t, network, endpoint)
	}
}

func assertEndpointClosed(t *testing.T, endpoint string) {
	t.Helper()
	if endpoint == "" {
		t.Fatal("no prepared endpoint")
	}
	conn, err := net.DialTimeout("tcp", endpoint, time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("retired endpoint still accepts connections")
	}
}

// Exercise real listeners, including DNS-over-TCP framing and query ID recovery.
func queryForwarderEndpoint(t *testing.T, network, endpoint string) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(context.Background(), network, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	if network == "tcp" {
		if err := binary.Write(conn, binary.BigEndian, uint16(len(query))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 65535)
	var n int
	if network == "tcp" {
		var size uint16
		if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
			t.Fatal(err)
		}
		n, err = io.ReadFull(conn, response[:size])
	} else {
		n, err = conn.Read(response)
	}
	if err != nil {
		t.Fatal(err)
	}
	var message dnsmessage.Message
	if err := message.Unpack(response[:n]); err != nil {
		t.Fatal(err)
	}
	if message.Header.ID != 77 || message.Header.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("response = %+v", message)
	}
}

func TestForwardersRetainedEndpointFollowsMagicDNSNames(t *testing.T) {
	var forwarders Forwarders
	defer forwarders.Close()
	canonical := netip.MustParseAddr("100.101.102.103")
	engine := &struct {
		networkDialer
		functionQueryer
	}{functionQueryer: func(name string, typ dnsmessage.Type) ([]byte, error) {
		return upstreamAnswer(t, 0, name, typ, []string{"server.home.ts.net."}, canonical), nil
	}}
	configure := func(effective netip.Addr) *Forwarder {
		t.Helper()
		cfg := LiveConfig{
			Domains: []Domain{{ProfileID: "home", Suffix: "home.ts.net"}},
			Records: []Record{{ProfileID: "home", Name: "server.home.ts.net", EffectiveIP: effective}},
			Routes:  []Route{{Suffix: "corp.example", ProfileID: "home", ProfileDNS: true}},
		}
		if err := forwarders.Configure(t.Context(), cfg, func(string) ProfileDialer { return engine }, func(LiveConfig) error { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, f := range forwarders.current {
			return f
		}
		t.Fatal("no forwarder installed")
		return nil
	}
	first := configure(netip.MustParseAddr("100.127.0.9"))
	if got, _ := resolvedAddrs(t, first, "app.corp.example.", dnsmessage.TypeA); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("100.127.0.9")}) {
		t.Fatalf("first answer = %v", got)
	}
	// The peer's effective IP changes without touching the route: the kept
	// endpoint must answer with the new address.
	second := configure(netip.MustParseAddr("100.127.0.10"))
	if second != first {
		t.Fatal("unchanged route replaced its endpoint")
	}
	if got, _ := resolvedAddrs(t, second, "app.corp.example.", dnsmessage.TypeA); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("100.127.0.10")}) {
		t.Fatalf("answer after names changed = %v", got)
	}
}
