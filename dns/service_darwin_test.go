//go:build darwin

package dns

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/control/controlknobs"
	"tailscale.com/health"
	tailscaledns "tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus"
)

type captureOSConfigurator struct {
	config tailscaledns.OSConfig
}

func (c *captureOSConfigurator) SetDNS(cfg tailscaledns.OSConfig) error {
	c.config = cfg
	return nil
}

func (*captureOSConfigurator) SupportsSplitDNS() bool { return true }

func (*captureOSConfigurator) GetBaseConfig() (tailscaledns.OSConfig, error) {
	return tailscaledns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}, nil
}

func (*captureOSConfigurator) Close() error { return nil }

func TestManagerUsesNativeSplitDNSAndAnswersEffectiveIP(t *testing.T) {
	wantIP := netip.MustParseAddr("100.127.0.7")
	const sharedName = "external-node.shared.example"
	dnsCfg, err := configForService(ServiceConfig{
		Domains: []Domain{{ProfileID: "home", Suffix: "home.example"}},
		Records: []Record{{ProfileID: "home", Name: sharedName, EffectiveIP: wantIP}},
	})
	if err != nil {
		t.Fatal(err)
	}

	bus := eventbus.NewWithOptions(eventbus.BusOptions{Logf: logger.Discard})
	defer bus.Close()
	netMon := netmon.NewStatic()
	defer netMon.Close()
	dialer := tsdial.NewDialer(netMon)
	dialer.Logf = logger.Discard
	dialer.SetBus(bus)
	defer dialer.Close()
	knobs := new(controlknobs.Knobs)
	knobs.ForceRegisterMagicDNSIPv4Only.Store(true)
	capture := new(captureOSConfigurator)
	configurator := &splitDNSConfigurator{
		OSConfigurator: capture,
		resolverDir:    t.TempDir(),
	}
	manager := tailscaledns.NewManager(logger.Discard, configurator, health.NewTracker(bus), dialer, nil, knobs, "darwin", bus)
	defer manager.Down()
	if err := manager.Set(dnsCfg); err != nil {
		t.Fatal(err)
	}

	wantDomain, err := dnsname.ToFQDN("home.example")
	if err != nil {
		t.Fatal(err)
	}
	wantSharedName, err := dnsname.ToFQDN(sharedName)
	if err != nil {
		t.Fatal(err)
	}
	if len(capture.config.Nameservers) != 1 || capture.config.Nameservers[0] != ServiceIP() {
		t.Fatalf("OS nameservers = %v, want %v", capture.config.Nameservers, ServiceIP())
	}
	if len(capture.config.MatchDomains) != 2 || capture.config.MatchDomains[0] != wantSharedName || capture.config.MatchDomains[1] != wantDomain {
		t.Fatalf("OS match domains = %v, want [%v %v]", capture.config.MatchDomains, wantSharedName, wantDomain)
	}
	if len(capture.config.SearchDomains) != 0 {
		t.Fatalf("OS search domains = %v, want none", capture.config.SearchDomains)
	}

	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(sharedName + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	response, err := manager.Query(context.Background(), query, "udp", netip.MustParseAddrPort("127.0.0.1:12345"))
	if err != nil {
		t.Fatal(err)
	}
	var parser dnsmessage.Parser
	if _, err := parser.Start(response); err != nil {
		t.Fatal(err)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	header, err := parser.AnswerHeader()
	if err != nil {
		t.Fatal(err)
	}
	if header.Type != dnsmessage.TypeA {
		t.Fatalf("answer type = %v, want A", header.Type)
	}
	answer, err := parser.AResource()
	if err != nil {
		t.Fatal(err)
	}
	if got := netip.AddrFrom4(answer.A); got != wantIP {
		t.Fatalf("MagicDNS answer = %v, want effective IP %v", got, wantIP)
	}

	const addedName = "peer.home.example"
	addedIP := netip.MustParseAddr("10.250.0.7")
	service := &managedService{manager: manager}
	if err := service.ConfigureFull(LiveConfig{
		Domains: []Domain{{ProfileID: "home", Suffix: "home.example"}},
		Records: []Record{{ProfileID: "home", Name: addedName, EffectiveIP: addedIP}},
	}); err != nil {
		t.Fatal(err)
	}
	if len(capture.config.MatchDomains) != 1 || capture.config.MatchDomains[0] != wantDomain {
		t.Fatalf("updated OS match domains = %v, want [%v]", capture.config.MatchDomains, wantDomain)
	}

	builder = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 2, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(addedName + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	query, err = builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	response, err = manager.Query(context.Background(), query, "udp", netip.MustParseAddrPort("127.0.0.1:12345"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Start(response); err != nil {
		t.Fatal(err)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	header, err = parser.AnswerHeader()
	if err != nil {
		t.Fatal(err)
	}
	answer, err = parser.AResource()
	if err != nil {
		t.Fatal(err)
	}
	if got := netip.AddrFrom4(answer.A); got != addedIP {
		t.Fatalf("updated MagicDNS answer = %v, want %v", got, addedIP)
	}
}

func TestManagerCompilesGlobalResolverWithoutDroppingMagicDNS(t *testing.T) {
	serviceIP := ServiceIP()
	dnsCfg, err := configForService(ServiceConfig{
		Domains: []Domain{{
			ProfileID:         "home",
			Suffix:            "home.example",
			AuthoritativeOnly: true,
		}},
		Records: []Record{{
			ProfileID:   "home",
			Name:        "peer.home.example",
			EffectiveIP: netip.MustParseAddr("100.127.0.7"),
		}},
		Routes: []Route{
			{Suffix: ".", ProfileID: "work", Resolvers: []*dnstype.Resolver{{Addr: "127.0.0.1:5353"}}},
			{Suffix: "home.example", ProfileID: "home"},
		},
		SearchDomains: []string{"home.example"},
	})
	if err != nil {
		t.Fatal(err)
	}

	bus := eventbus.NewWithOptions(eventbus.BusOptions{Logf: logger.Discard})
	defer bus.Close()
	netMon := netmon.NewStatic()
	defer netMon.Close()
	dialer := tsdial.NewDialer(netMon)
	dialer.Logf = logger.Discard
	dialer.SetBus(bus)
	defer dialer.Close()
	knobs := new(controlknobs.Knobs)
	knobs.ForceRegisterMagicDNSIPv4Only.Store(true)
	capture := new(captureOSConfigurator)
	configurator := &splitDNSConfigurator{
		OSConfigurator: capture,
		resolverDir:    t.TempDir(),
	}
	manager := tailscaledns.NewManager(logger.Discard, configurator, health.NewTracker(bus), dialer, nil, knobs, "darwin", bus)
	defer manager.Down()
	if err := manager.Set(dnsCfg); err != nil {
		t.Fatal(err)
	}

	if len(capture.config.Nameservers) != 1 || capture.config.Nameservers[0] != serviceIP {
		t.Fatalf("OS nameservers = %v, want %v", capture.config.Nameservers, serviceIP)
	}
	if len(capture.config.MatchDomains) != 0 {
		t.Fatalf("root resolver unexpectedly compiled as split DNS: %v", capture.config.MatchDomains)
	}
	if len(capture.config.SearchDomains) != 0 {
		t.Fatalf("global OS config unexpectedly contains search domains: %v", capture.config.SearchDomains)
	}
	searchConfig, err := os.ReadFile(filepath.Join(configurator.resolverDir, tailmixSearchResolverFile))
	if err != nil {
		t.Fatal(err)
	}
	wantSearchConfig := tailmixResolverFileHeader + "search home.example\n"
	if string(searchConfig) != wantSearchConfig {
		t.Fatalf("search resolver config = %q, want %q", searchConfig, wantSearchConfig)
	}

	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 3, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("peer.home.example."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	response, err := manager.Query(context.Background(), query, "udp", netip.MustParseAddrPort("127.0.0.1:12345"))
	if err != nil {
		t.Fatal(err)
	}
	var parser dnsmessage.Parser
	if _, err := parser.Start(response); err != nil {
		t.Fatal(err)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	if _, err := parser.AnswerHeader(); err != nil {
		t.Fatal(err)
	}
	answer, err := parser.AResource()
	if err != nil {
		t.Fatal(err)
	}
	if got := netip.AddrFrom4(answer.A); got != netip.MustParseAddr("100.127.0.7") {
		t.Fatalf("MagicDNS answer = %v, want 100.127.0.7", got)
	}

	dnsCfg.DefaultResolvers = nil
	if err := manager.Set(dnsCfg); err != nil {
		t.Fatal(err)
	}
	wantSearchDomain, err := dnsname.ToFQDN("home.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(capture.config.MatchDomains) != 1 || capture.config.MatchDomains[0] != wantSearchDomain {
		t.Fatalf("split DNS match domains = %v, want [%v]", capture.config.MatchDomains, wantSearchDomain)
	}
	if len(capture.config.SearchDomains) != 1 || capture.config.SearchDomains[0] != wantSearchDomain {
		t.Fatalf("split DNS search domains = %v, want [%v]", capture.config.SearchDomains, wantSearchDomain)
	}
	if _, err := os.Stat(filepath.Join(configurator.resolverDir, tailmixSearchResolverFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("tailmix global search resolver remains after returning to split DNS: %v", err)
	}
}
