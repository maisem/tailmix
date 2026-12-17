package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/types/dnstype"
)

type forwarderKey struct {
	profile    ProfileDialer
	profileDNS bool
	resolvers  string
}

// Forwarders owns the local endpoints that route DNS through profile engines.
// Its zero value is ready to use. The caller serializes Configure and Close.
// Lookup must return the same comparable dialer (normally an engine pointer)
// until that profile restarts; replacement engines get fresh endpoints.
type Forwarders struct {
	current map[forwarderKey]*Forwarder
}

// Configure installs profile-scoped resolvers through apply. It retains the
// previous endpoints on failure and retires unused endpoints after success,
// letting already accepted queries finish.
// Forwarders survive unchanged reconciles. Only a changed route or restarted
// profile replaces its listener; unrelated profile engines remain untouched.
func (f *Forwarders) Configure(ctx context.Context, cfg LiveConfig, lookup func(string) ProfileDialer, apply func(LiveConfig) error) error {
	cfg.Routes = append([]Route(nil), cfg.Routes...)
	names := NewMagicDNSNames(cfg.Domains, cfg.Records)
	next := make(map[forwarderKey]*Forwarder)
	addresses := make(map[forwarderKey]map[netip.Addr]netip.Addr)
	created := make(map[forwarderKey]*Forwarder)
	closeCreated := func() error {
		var errs []error
		for _, forwarder := range created {
			errs = append(errs, forwarder.Close())
		}
		return errors.Join(errs...)
	}
	for i := range cfg.Routes {
		route := &cfg.Routes[i]
		blockedRoot := route.Suffix == "." && !route.ProfileDNS && len(route.Resolvers) == 0
		if !blockedRoot && !route.ProfileDNS && len(route.Resolvers) == 0 {
			continue
		}
		active := lookup(route.ProfileID)
		if active == nil && !blockedRoot {
			return errors.Join(errors.New("DNS route selected unavailable profile"), closeCreated())
		}
		encoded, err := json.Marshal(route.Resolvers)
		if err != nil {
			return errors.Join(fmt.Errorf("encode DNS resolvers: %w", err), closeCreated())
		}
		key := forwarderKey{profile: active, profileDNS: route.ProfileDNS, resolvers: string(encoded)}
		if blockedRoot {
			key = forwarderKey{resolvers: "blocked-root"}
		}
		forwarder := next[key]
		if forwarder == nil {
			forwarder = f.current[key]
		}
		if forwarder == nil {
			if blockedRoot {
				forwarder, err = StartProfileDNSForwarder(ctx, blockedRootDNS{}, nil)
			} else if route.ProfileDNS {
				queryer, ok := active.(ProfileDNSQueryer)
				if !ok {
					return errors.Join(errors.New("profile does not expose its effective DNS resolver"), closeCreated())
				}
				forwarder, err = StartProfileDNSForwarder(ctx, queryer, names)
			} else {
				forwarder, err = StartForwarder(ctx, active, route.Resolvers, names)
			}
			if err != nil {
				return errors.Join(fmt.Errorf("start profile DNS forwarder: %w", err), closeCreated())
			}
			created[key] = forwarder
		}
		next[key] = forwarder
		// Routes sharing a forwarder share its profile, so their addresses agree.
		addresses[key] = route.Addresses
		route.Resolvers = []*dnstype.Resolver{forwarder.Resolver()}
	}
	if err := apply(cfg); err != nil {
		return errors.Join(err, closeCreated())
	}
	for key, forwarder := range f.current {
		if next[key] == nil {
			forwarder.Retire()
		}
	}
	for key, forwarder := range next {
		if key.resolvers != "blocked-root" {
			forwarder.SetNames(names)
			forwarder.SetAddresses(addresses[key])
		}
	}
	f.current = next
	return nil
}

func (f *Forwarders) Close() error {
	var errs []error
	for _, forwarder := range f.current {
		errs = append(errs, forwarder.Close())
	}
	f.current = nil
	return errors.Join(errs...)
}

// A nil default resolver means "no default DNS configuration" to the shared
// Manager. Use an explicit local failure endpoint instead so the host captures
// all DNS for an unavailable selected root and never uses the device resolver.
type blockedRootDNS struct{}

func (blockedRootDNS) QueryDNS(name string, queryType dnsmessage.Type) ([]byte, error) {
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	return (&dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure},
		Questions: []dnsmessage.Question{{Name: qname, Type: queryType, Class: dnsmessage.ClassINET}},
	}).Pack()
}
