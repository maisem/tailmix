package dns

import (
	"errors"
	"net/netip"
	tailscaledns "tailscale.com/net/dns"
	"testing"
)

type ownedConfigurator struct {
	sets, closes int
	failure      error
}

func (c *ownedConfigurator) SetDNS(cfg tailscaledns.OSConfig) error {
	c.sets++
	if c.failure != nil {
		return c.failure
	}
	return nil
}
func (c *ownedConfigurator) Close() error { c.closes++; return nil }

func TestInjectedConfiguratorLifecycle(t *testing.T) {
	cfg := ServiceConfig{ResolverIP: netip.MustParseAddr("100.127.0.2")}
	c := new(ownedConfigurator)
	s, err := StartServiceWithConfigurator(cfg, c)
	if err != nil {
		t.Fatal(err)
	}
	if c.sets == 0 {
		t.Fatal("host configurator was not called")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if c.closes != 1 {
		t.Fatalf("closed %d times", c.closes)
	}
	for _, invalid := range []bool{false, true} {
		c := &ownedConfigurator{failure: errors.New("host rejected DNS")}
		cfg := cfg
		if invalid {
			cfg.ResolverIP = netip.Addr{}
		}
		if _, err := StartServiceWithConfigurator(cfg, c); err == nil {
			t.Fatal("expected failure")
		}
		if c.closes != 1 {
			t.Fatalf("failed start closed %d times", c.closes)
		}
	}
}

func (*ownedConfigurator) SupportsSplitDNS() bool { return true }
func (*ownedConfigurator) GetBaseConfig() (tailscaledns.OSConfig, error) {
	return tailscaledns.OSConfig{}, tailscaledns.ErrGetBaseConfigNotSupported
}
