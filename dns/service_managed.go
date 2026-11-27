package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"tailscale.com/control/controlknobs"
	"tailscale.com/health"
	tailscaledns "tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
)

type resolverIPConfigurator struct {
	tailscaledns.OSConfigurator
	resolverIP netip.Addr
}

func (c resolverIPConfigurator) SetDNS(cfg tailscaledns.OSConfig) error {
	for i, nameserver := range cfg.Nameservers {
		if nameserver == ServiceIP() {
			cfg.Nameservers[i] = c.resolverIP
		}
	}
	return c.OSConfigurator.SetDNS(cfg)
}

type serviceRuntime struct {
	logf   logger.Logf
	bus    *eventbus.Bus
	health *health.Tracker
	netMon *netmon.Monitor
	dialer *tsdial.Dialer
	knobs  *controlknobs.Knobs
}

func newServiceRuntime(logf logger.Logf) *serviceRuntime {
	if logf == nil {
		logf = logger.Discard
	}
	bus := eventbus.NewWithOptions(eventbus.BusOptions{Logf: logf})
	netMon := netmon.NewStatic()
	dialer := tsdial.NewDialer(netMon)
	dialer.Logf = logf
	dialer.SetBus(bus)
	knobs := new(controlknobs.Knobs)
	knobs.ForceRegisterMagicDNSIPv4Only.Store(true)
	return &serviceRuntime{
		logf:   logf,
		bus:    bus,
		health: health.NewTracker(bus),
		netMon: netMon,
		dialer: dialer,
		knobs:  knobs,
	}
}

func (r *serviceRuntime) close() error {
	err := errors.Join(r.dialer.Close(), r.netMon.Close())
	r.bus.Close()
	return err
}

type managedService struct {
	*packetService
	manager   *tailscaledns.Manager
	runtime   *serviceRuntime
	closeOnce sync.Once
	closeErr  error
}

// StartServiceWithConfigurator starts packet DNS using a caller-owned host policy.
// The service takes ownership of configurator and closes it on shutdown.
func StartServiceWithConfigurator(cfg ServiceConfig, configurator tailscaledns.OSConfigurator) (Service, error) {
	if configurator == nil {
		return nil, errors.New("DNS configurator is required")
	}
	// Use the manager's generic split-DNS path rather than any
	// platform-specific heuristics: the injected configurator, not the
	// manager, decides how the host applies split DNS and base resolvers.
	return startManagedService(cfg, newServiceRuntime(cfg.Logf), configurator, "linux")
}

// startManagedService takes ownership of runtime and configurator. goos selects
// the platform behavior of Tailscale's DNS manager.
func startManagedService(cfg ServiceConfig, runtime *serviceRuntime, configurator tailscaledns.OSConfigurator, goos string) (*managedService, error) {
	if !cfg.ResolverIP.Is4() {
		_ = configurator.Close()
		_ = runtime.close()
		return nil, fmt.Errorf("MagicDNS resolver IP must be IPv4: %v", cfg.ResolverIP)
	}
	dnsCfg, err := configForService(cfg)
	if err != nil {
		_ = configurator.Close()
		_ = runtime.close()
		return nil, err
	}
	manager := tailscaledns.NewManager(
		runtime.logf,
		configurator,
		runtime.health,
		runtime.dialer,
		nil,
		runtime.knobs,
		goos,
		runtime.bus,
	)
	if manager == nil {
		_ = configurator.Close()
		_ = runtime.close()
		return nil, errors.New("this build does not include Tailscale DNS support")
	}
	if err := manager.Set(dnsCfg); err != nil {
		_ = manager.Down()
		_ = runtime.close()
		return nil, fmt.Errorf("configure MagicDNS: %w", err)
	}
	packetService, err := newPacketService(manager, cfg.ResolverIP, runtime.logf)
	if err != nil {
		_ = manager.Down()
		_ = runtime.close()
		return nil, err
	}
	return &managedService{
		packetService: packetService,
		manager:       manager,
		runtime:       runtime,
	}, nil
}

func (s *managedService) Configure(domains []Domain, records []Record) error {
	return s.ConfigureFull(LiveConfig{Domains: domains, Records: records})
}

func (s *managedService) ConfigureFull(cfg LiveConfig) error {
	dnsCfg, err := configForService(ServiceConfig{
		Domains:       cfg.Domains,
		Records:       cfg.Records,
		Routes:        cfg.Routes,
		SearchDomains: cfg.SearchDomains,
	})
	if err != nil {
		return err
	}
	if err := s.manager.Set(dnsCfg); err != nil {
		return fmt.Errorf("reconfigure MagicDNS: %w", err)
	}
	return nil
}

func (s *managedService) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = errors.Join(s.packetService.Close(), s.manager.Down(), s.runtime.close())
	})
	return s.closeErr
}
