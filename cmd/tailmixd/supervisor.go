package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maisem/tailmix/controlapi"
	tailmixdns "github.com/maisem/tailmix/dns"
	"github.com/maisem/tailmix/effectiveip"
	"github.com/maisem/tailmix/hosttun"
	"github.com/maisem/tailmix/networkplan"
	"github.com/maisem/tailmix/operator"
	"github.com/maisem/tailmix/packetmap"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/profilesocket"
	"github.com/maisem/tailmix/routingpolicy"
	"github.com/maisem/tailmix/socksproxy"
	"github.com/maisem/tailmix/state"
	"github.com/maisem/tailmix/tunmux"
	"github.com/maisem/tailmix/wireguardcfg"
)

type daemonConfig struct {
	Mode         string
	TUNName      string
	SocketDir    string
	SOCKSAddr    string
	Verbose      bool
	LogUpload    bool
	LogUploadURL string
	Stderr       io.Writer
	Updater      binaryUpdater
	Version      string
	UpdateRoot   string
	UpdateDelay  func(bool) time.Duration
	// Interfaces lists host interfaces to detect another connected
	// Tailscale client. Nil disables the check.
	Interfaces func() ([]interfaceAddrs, error)
}

type managedProfile struct {
	runtime     runtimeProfile
	cancel      context.CancelFunc
	status      tailmixprofile.Status
	statusFresh bool
}

type runtimeUpdate struct {
	profileID string
	err       error
}

// supervisor is the single owner of desired profile state and live aggregate
// networking. The HTTP API serializes mutations through mu; watcher callbacks
// only enqueue observations.
type supervisor struct {
	store *state.JSONStore
	cfg   daemonConfig

	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	st            state.State
	initial       map[string]runtimeProfile
	runtimes      map[string]*managedProfile
	lastErrors    map[string]string
	updates       chan runtimeUpdate
	profileAPIs   *profileAPIGroup
	control       *controlServer
	host          hosttun.Host
	mux           *tunmux.Mux
	publishedTUN  packetmap.Table
	dnsService    tailmixdns.Service
	dnsForwarders tailmixdns.Forwarders
	// planner derives the network outputs; planPending holds outputs whose
	// last apply failed, and appliedEngines the engines behind the applied
	// DNS forwarders or SOCKS dialers.
	planner        networkplan.Planner
	planPending    networkplan.Changes
	appliedEngines map[string]tailmixprofile.Engine
	socksListener  net.Listener
	socksRouter    *socksproxy.DynamicRouter
	networkErr     chan error
	networkChanged chan struct{}
	reconcileErr   string
	updateMu       sync.Mutex
	updateWake     chan struct{}
	updateRestart  chan updateRestart
	eventRevision  uint64
	eventChanged   chan struct{}
	eventDigest    [32]byte

	leaseActivity effectiveip.ActivityTracker

	// operators may manage tailmixd without root. It mirrors st.Operators and
	// is read for every new control and profile LocalAPI connection.
	operators atomic.Pointer[operator.Set]
}

func newSupervisor(store *state.JSONStore, st state.State, initial []runtimeProfile, cfg daemonConfig) *supervisor {
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	initialByID := make(map[string]runtimeProfile, len(initial))
	for _, rp := range initial {
		initialByID[rp.State.ID] = rp
	}
	s := &supervisor{
		store:          store,
		cfg:            cfg,
		st:             state.Clone(st),
		initial:        initialByID,
		runtimes:       map[string]*managedProfile{},
		lastErrors:     map[string]string{},
		updates:        make(chan runtimeUpdate, 128),
		networkErr:     make(chan error, 4),
		networkChanged: make(chan struct{}, 1),
		updateWake:     make(chan struct{}, 1),
		updateRestart:  make(chan updateRestart, 1),
	}
	s.leaseActivity.SetLeases(networkplan.LeasesFromState(st.Leases))
	s.loadOperators(s.st)
	return s
}

func (s *supervisor) Run(ctx context.Context) (retErr error) {
	s.mu.Lock()
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.profileAPIs = newProfileAPIGroup(s.ctx, s.cfg.SocketDir, &s.operators, s.cfg.Stderr)
	if err := s.startAggregateLocked(); err != nil {
		s.mu.Unlock()
		return errors.Join(err, s.close())
	}
	for _, configured := range s.st.Profiles {
		if s.st.Down || configured.Disabled || configured.Removed {
			continue
		}
		initial := s.initial[configured.ID]
		if err := s.startProfileLocked(configured, "", initial.AuthKeyEnv); err != nil {
			s.lastErrors[configured.ID] = err.Error()
			fmt.Fprintf(s.cfg.Stderr, "profile %s failed to start: %v\n", profileName(configured), err)
		}
	}
	s.reconcileAtStartLocked()
	control, err := startControlServer(s.ctx, s.cfg.SocketDir, &s.operators, s)
	if err != nil {
		s.mu.Unlock()
		return errors.Join(err, s.close())
	}
	s.control = control
	fmt.Fprintf(s.cfg.Stderr, "daemon control socket %s\n", profilesocket.ControlPath(s.cfg.SocketDir))
	fmt.Fprintf(s.cfg.Stderr, "started %d enabled profile runtime(s)\n", len(s.runtimes))
	s.mu.Unlock()
	if s.cfg.Updater != nil {
		go s.runUpdateLoop(s.ctx)
	}

	defer func() {
		retErr = errors.Join(retErr, s.close())
	}()
	var netTimer *time.Timer
	var netTimerC <-chan time.Time
	// reapplyAttempt counts the attempts since the last network event.
	reapplyAttempt := 0
	if s.cfg.Mode == "tun" && startNetworkChangeWatcher != nil {
		stop, err := startNetworkChangeWatcher(s.notifyNetworkChanged)
		if err != nil {
			fmt.Fprintf(s.cfg.Stderr, "network change watcher unavailable: %v\n", err)
		} else {
			defer stop()
			netTimer = time.NewTimer(time.Hour)
			netTimer.Stop()
			defer netTimer.Stop()
		}
	}
	for {
		select {
		case <-s.networkChanged:
			if netTimer != nil {
				// Restart the timer so a burst of events is applied once,
				// after the network has been quiet for the debounce period.
				// A new event also restarts the retry schedule.
				reapplyAttempt = 0
				netTimer.Reset(networkChangeDebounce)
				netTimerC = netTimer.C
			}
		case <-netTimerC:
			netTimerC = nil
			reapplyAttempt++
			if wait, retry := s.reapplyStep(reapplyAttempt); retry {
				netTimer.Reset(wait)
				netTimerC = netTimer.C
			}
		case err := <-s.networkErr:
			if err != nil {
				return err
			}
		case err := <-control.Errors():
			if err != nil {
				return fmt.Errorf("daemon control server: %w", err)
			}
			return nil
		case err := <-s.profileAPIs.Errors():
			if err != nil {
				fmt.Fprintf(s.cfg.Stderr, "profile LocalAPI error: %v\n", err)
			}
		case update := <-s.updates:
			s.mu.Lock()
			s.observeRuntimeUpdateLocked(update)
			s.mu.Unlock()
		case restart := <-s.updateRestart:
			return &restart
		}
	}
}

func (s *supervisor) observeRuntimeUpdateLocked(update runtimeUpdate) {
	revision := s.eventRevision
	if update.err != nil {
		s.lastErrors[update.profileID] = update.err.Error()
		fmt.Fprintf(s.cfg.Stderr, "profile %s watcher: %v\n", s.nameForIDLocked(update.profileID), update.err)
	} else if managed, ok := s.runtimes[update.profileID]; ok {
		if err := s.reconcileLocked(); err != nil {
			if engineApplyDegraded(managed.runtime.Engine) {
				s.lastErrors[update.profileID] = wireGuardApplyDegradedMessage(err)
			} else {
				s.lastErrors[update.profileID] = err.Error()
			}
			fmt.Fprintf(s.cfg.Stderr, "profile %s reconcile: %v\n", s.nameForIDLocked(update.profileID), err)
		}
	}
	s.publishEventsLocked()
	// An engine notification is authoritative even when our aggregate
	// projection is unchanged. Other read endpoints may expose fields that
	// are not represented in the cached profile status.
	if update.err == nil && s.eventRevision == revision {
		s.invalidateEventsLocked()
	}
}

func (s *supervisor) SetDaemonUp(_ context.Context, up bool) (controlapi.DaemonState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishEventsLocked()

	wantDown := !up
	if s.st.Down != wantDown {
		before := state.Clone(s.st)
		s.st.Down = wantDown
		if err := s.store.Save(s.st); err != nil {
			s.st = before
			return controlapi.DaemonState{}, err
		}
	}

	if up {
		var stopErrs []error
		for id := range s.runtimes {
			configured := profileByID(&s.st, id)
			if configured != nil && !configured.Disabled && !configured.Removed {
				continue
			}
			if err := s.stopProfileLocked(id); err != nil {
				stopErrs = append(stopErrs, err)
			}
		}
		for _, configured := range s.st.Profiles {
			if configured.Disabled || configured.Removed {
				continue
			}
			initial := s.initial[configured.ID]
			if err := s.startProfileLocked(configured, "", initial.AuthKeyEnv); err != nil {
				s.lastErrors[configured.ID] = err.Error()
			}
		}
		reconcileErr := s.reconcileLocked()
		if stopErr := errors.Join(stopErrs...); stopErr != nil {
			return s.daemonStateLocked(), controlapi.NewError("runtime_stop_failed", "%v", errors.Join(stopErr, reconcileErr))
		}
		if reconcileErr != nil {
			return s.daemonStateLocked(), controlapi.NewError("reconcile_failed", "%v", reconcileErr)
		}
		return s.daemonStateLocked(), nil
	}

	var stopErrs []error
	for id := range s.runtimes {
		if err := s.stopProfileLocked(id); err != nil {
			stopErrs = append(stopErrs, err)
		}
	}
	reconcileErr := s.reconcileLocked()
	if stopErr := errors.Join(stopErrs...); stopErr != nil {
		return s.daemonStateLocked(), controlapi.NewError("runtime_stop_failed", "%v", errors.Join(stopErr, reconcileErr))
	}
	if reconcileErr != nil {
		return s.daemonStateLocked(), controlapi.NewError("reconcile_failed", "%v", reconcileErr)
	}
	return s.daemonStateLocked(), nil
}

func (s *supervisor) daemonStateLocked() controlapi.DaemonState {
	state := "up"
	if s.st.Down {
		state = "down"
	}
	return controlapi.DaemonState{State: state}
}

func (s *supervisor) requireDaemonUpLocked() error {
	if !s.st.Down {
		return nil
	}
	return controlapi.NewError("daemon_down", "tailmix is down; run \"tailmix up\" first")
}

func (s *supervisor) startAggregateLocked() error {
	switch s.cfg.Mode {
	case "tun":
		host, err := hosttun.Open(hosttun.OpenConfig{Name: s.cfg.TUNName, Logf: prefixedLogf(s.cfg.Stderr, "tun")})
		if err != nil {
			return err
		}
		s.host = host
		dnsService, err := tailmixdns.StartService(tailmixdns.ServiceConfig{
			TunName:    host.Name(),
			ResolverIP: s.st.DNSIP,
			Logf:       prefixedLogf(s.cfg.Stderr, "dns"),
		})
		if err != nil {
			_ = host.Close()
			s.host = nil
			return err
		}
		s.dnsService = dnsService
		s.mux = tunmux.NewMux(host.Device(), nil, packetmap.New(packetmap.Table{}), prefixedLogf(s.cfg.Stderr, "tun"))
		s.mux.SetActivityTracker(&s.leaseActivity)
		s.mux.SetLocalPacketHandler(dnsService)
		go func() {
			if err := s.mux.Run(s.ctx, host); err != nil && s.ctx.Err() == nil {
				s.networkErr <- fmt.Errorf("TUN multiplexer: %w", err)
			}
		}()
		fmt.Fprintf(s.cfg.Stderr, "TUN %s opened\n", host.Name())
	case "socks":
		router, err := socksproxy.NewRouterWithRoutes(nil, nil, nil)
		if err != nil {
			return err
		}
		s.socksRouter = socksproxy.NewDynamicRouter(router)
		s.socksRouter.SetActivityTracker(&s.leaseActivity)
		listener, err := net.Listen("tcp", s.cfg.SOCKSAddr)
		if err != nil {
			return err
		}
		s.socksListener = listener
		go func() {
			if err := socksproxy.Serve(s.ctx, listener, s.socksRouter, prefixedLogf(s.cfg.Stderr, "socks")); err != nil && s.ctx.Err() == nil {
				s.networkErr <- fmt.Errorf("SOCKS server: %w", err)
			}
		}()
		fmt.Fprintf(s.cfg.Stderr, "SOCKS listening on %s\n", listener.Addr())
	default:
		return fmt.Errorf("unsupported networking mode %q", s.cfg.Mode)
	}
	return nil
}

// profileTUNQueuesLocked returns the queue count for a new profile TUN: one
// per host TUN queue, so the profile engine reads them in parallel.
func (s *supervisor) profileTUNQueuesLocked() int {
	if s.mux == nil {
		return 1
	}
	return s.mux.HostQueues()
}

func (s *supervisor) startProfileLocked(configured state.Profile, authKey, authKeyEnv string) error {
	return s.startProfileLockedWithWireGuardTransition(configured, authKey, authKeyEnv, false)
}

func (s *supervisor) startProfileLockedWithWireGuardTransition(configured state.Profile, authKey, authKeyEnv string, wireGuardTransition bool) error {
	if _, ok := s.runtimes[configured.ID]; ok {
		return nil
	}
	runtimeCtx, cancel := context.WithCancel(s.ctx)
	rp := runtimeProfile{State: configured, AuthKeyEnv: authKeyEnv}
	var profileTUN *tunmux.ChanTUN
	if s.cfg.Mode == "tun" {
		profileTUN = tunmux.NewChanTUN("tailmix-"+dnsLabel(configured.ID), s.profileTUNQueuesLocked())
		rp.Tun = profileTUN
	}
	switch configured.Kind {
	case "", state.ProfileKindTailscale:
		cfg, err := tsnetConfig(rp, s.cfg.Stderr, s.cfg.Verbose, s.cfg.LogUpload, s.cfg.LogUploadURL)
		if err != nil {
			cancel()
			return err
		}
		if authKey != "" {
			cfg.AuthKey = authKey
		}
		rp.Engine = tailmixprofile.NewTSNetEngine(cfg)
	case state.ProfileKindWireGuard:
		if s.cfg.Mode != "tun" {
			cancel()
			return errors.New("WireGuard profiles require TUN mode")
		}
		if configured.WireGuard == nil {
			cancel()
			return errors.New("WireGuard profile has no configuration")
		}
		secrets, err := readWireGuardSecrets(configured.StateDir, configured.WireGuardSecretFile)
		if err != nil {
			cancel()
			return fmt.Errorf("read WireGuard profile secrets: %w", err)
		}
		rp.Engine = tailmixprofile.NewWireGuardEngine(tailmixprofile.WireGuardEngineConfig{
			ProfileID:       configured.ID,
			Alias:           profileName(configured),
			Config:          configured.WireGuard.Clone(),
			Secrets:         secrets,
			Tun:             rp.Tun,
			ShieldsUp:       configured.WireGuardShieldsUp,
			StartRestricted: wireGuardTransition,
		})
	default:
		cancel()
		return fmt.Errorf("unsupported profile kind %q", configured.Kind)
	}
	if err := rp.Engine.Start(runtimeCtx); err != nil {
		cancel()
		_ = rp.Engine.Close()
		return fmt.Errorf("start engine: %w", err)
	}
	managed := &managedProfile{runtime: rp, cancel: cancel}
	s.runtimes[configured.ID] = managed
	if s.mux != nil {
		if err := s.mux.AddProfile(configured.ID, profileTUN); err != nil {
			delete(s.runtimes, configured.ID)
			cancel()
			_ = rp.Engine.Close()
			return err
		}
	}
	if _, exposesLocalAPI := rp.Engine.(tailmixprofile.LocalBackendProvider); exposesLocalAPI {
		if err := s.profileAPIs.Start(rp); err != nil {
			if s.mux != nil {
				s.mux.RemoveProfile(configured.ID)
			}
			delete(s.runtimes, configured.ID)
			cancel()
			_ = rp.Engine.Close()
			return err
		}
	}
	status, err := rp.Engine.Status(runtimeCtx)
	if err == nil {
		managed.status = status
		delete(s.lastErrors, configured.ID)
	} else {
		s.lastErrors[configured.ID] = err.Error()
	}
	go s.watchProfile(runtimeCtx, configured.ID, rp.Engine)
	return nil
}

func (s *supervisor) watchProfile(ctx context.Context, profileID string, engine tailmixprofile.Engine) {
	for {
		err := engine.WatchUpdates(ctx, func() {
			select {
			case s.updates <- runtimeUpdate{profileID: profileID}:
			case <-ctx.Done():
			}
		})
		if err == nil || ctx.Err() != nil {
			return
		}
		select {
		case s.updates <- runtimeUpdate{profileID: profileID, err: err}:
		case <-ctx.Done():
			return
		}
		// Reconnect the event source after failure. This retries only the
		// watch, never periodic status reads; its initial event refreshes
		// anything that changed while disconnected.
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *supervisor) stopProfileLocked(profileID string) error {
	managed, ok := s.runtimes[profileID]
	if !ok {
		return nil
	}
	delete(s.runtimes, profileID)
	if s.mux != nil {
		s.mux.RemoveProfile(profileID)
	}
	apiErr := s.profileAPIs.Stop(profileID)
	managed.cancel()
	engineErr := managed.runtime.Engine.Close()
	return errors.Join(apiErr, engineErr)
}

func (s *supervisor) reconcileLocked() (err error) {
	defer s.publishEventsLocked()
	defer func() {
		if err != nil {
			s.reconcileErr = err.Error()
		} else {
			s.reconcileErr = ""
		}
	}()
	observedStatuses := s.statusesLocked()
	if err := s.setRoutePreferencesLocked(); err != nil {
		return err
	}
	if err := s.setExitNodePreferencesLocked(observedStatuses); err != nil {
		return err
	}
	// Re-read preferences after applying them. Host default routes must not be
	// published until the selected engine reports the requested stable
	// exit-node ID.
	statuses := usableStatuses(s.statusesLocked())
	if err := s.refreshLeasesLocked(statuses, time.Now()); err != nil {
		return fmt.Errorf("save effective lease observations: %w", err)
	}
	return s.applyPlanLocked(statuses)
}

// applyPlanLocked applies only the outputs the planner reports as changed,
// plus any whose previous apply failed. Status-only updates apply nothing.
func (s *supervisor) applyPlanLocked(statuses []tailmixprofile.Status) error {
	plan, changes, err := s.planner.Update(s.st, statuses)
	if err != nil {
		return fmt.Errorf("build network plan: %w", err)
	}
	// Forwarders and SOCKS dialers reach peers through engines, so a restarted
	// engine needs new ones even when its status, and therefore the plan, is
	// unchanged.
	changes.Mapping = changes.Mapping || s.planPending.Mapping
	changes.DNS = changes.DNS || s.planPending.DNS || s.enginesChangedLocked()
	s.planPending = networkplan.Changes{State: s.planPending.State, Mapping: changes.Mapping, DNS: changes.DNS}
	if s.cfg.Mode == "socks" {
		// The router holds address, route and name policy plus the dialers.
		if changes.Mapping || changes.DNS {
			router, err := socksRouter(plan, statuses, s.runtimes)
			if err != nil {
				return err
			}
			s.socksRouter.Set(router)
			s.recordEnginesLocked()
			s.planPending.Mapping, s.planPending.DNS = false, false
		}
		return s.adoptPlanLocked(plan)
	}
	if changes.Mapping {
		// Publish the fail-closed packet policy before changing host routes.
		// Removed routes can only be dropped, and newly installed host routes
		// immediately see their final profile selection.
		s.mux.SetMapper(packetmap.New(plan.Table))
		if err := s.host.Configure(plan.HostConfig); err != nil {
			return fmt.Errorf("configure aggregate TUN: %w", err)
		}
		s.publishedTUN = plan.Table
		s.planPending.Mapping = false
	}
	if changes.DNS {
		if err := s.configureDNSLocked(plan.DNSConfig); err != nil {
			return fmt.Errorf("configure aggregate DNS: %w", err)
		}
		s.recordEnginesLocked()
		s.planPending.DNS = false
	}
	return s.adoptPlanLocked(plan)
}

// reconcileAtStartLocked applies the initial plan. A failure does not stop the
// daemon: it keeps running degraded, reports the error through status, and
// tries again like after a network change, so the control API stays available
// to fix or remove the cause.
func (s *supervisor) reconcileAtStartLocked() {
	err := s.reconcileLocked()
	switch {
	case err == nil:
	case errors.Is(err, effectiveip.ErrPoolExhausted):
		// Keep control running so a later profile update or API request can
		// retry after absent leases finish their grace period.
		fmt.Fprintln(s.cfg.Stderr, "effective IP pool exhausted; waiting for a reconciliation retry")
	default:
		s.logReapplyLocked("initial network configuration failed; running degraded: %v", err)
		s.notifyNetworkChanged()
	}
}

// notifyNetworkChanged records a host network change without blocking.
func (s *supervisor) notifyNetworkChanged() {
	select {
	case s.networkChanged <- struct{}{}:
	default:
	}
}

// reapplyStep makes re-apply attempt number attempt (counted from 1) after a
// network change. It reports whether to try again and how long to wait first.
//
// The OS can drop or hide the host routes and DNS configuration tailmixd
// installed when the uplink changes while tailmixd's plan stays the same, so
// nothing else would install them again. The host Configure reads the
// installed state back and only changes what differs, and the DNS
// configuration is rewritten. While the network is still settling the apply
// can fail, so a failure is retried after the waits in reapplyBackoff. Only
// the final failure is reported as an error.
//
// This does not fix macOS keeping stale resolver state in configd after the
// resolver files were rewritten: that case is still open.
func (s *supervisor) reapplyStep(attempt int) (wait time.Duration, retry bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	applied, err := s.reapplyHostLocked()
	switch {
	case !applied:
		// The daemon is down or has no host TUN: nothing to restore.
		return 0, false
	case err == nil:
		s.logReapplyLocked("network change: reapplied after attempt %d", attempt)
		return 0, false
	case attempt <= len(reapplyBackoff):
		return reapplyBackoff[attempt-1], true
	default:
		s.logReapplyLocked("re-apply network configuration after network change failed after %d attempts: %v", attempt, err)
		return 0, false
	}
}

// logReapplyLocked prints a timestamped line. The re-apply runs unattended,
// so the time of each outcome is what lets a log be matched to a network
// change.
func (s *supervisor) logReapplyLocked(format string, args ...any) {
	fmt.Fprintf(s.cfg.Stderr, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

// reapplyHostLocked marks the host routes and DNS configuration pending and
// reconciles. applied is false if there was nothing to do because the daemon
// is down or has no host TUN.
func (s *supervisor) reapplyHostLocked() (applied bool, err error) {
	if s.st.Down || s.host == nil {
		return false, nil
	}
	s.planPending.Mapping = true
	s.planPending.DNS = true
	return true, s.reconcileLocked()
}

func (s *supervisor) adoptPlanLocked(plan networkplan.Plan) error {
	if !s.st.Equal(plan.State) {
		// Plans share memory with the planner, and s.st is edited in place.
		s.st = state.Clone(plan.State)
		s.leaseActivity.SetLeases(networkplan.LeasesFromState(s.st.Leases))
		s.planPending.State = true
	}
	if s.planPending.State {
		if err := s.store.Save(s.st); err != nil {
			return fmt.Errorf("save reconciled state: %w", err)
		}
		s.planPending.State = false
	}
	return nil
}

func (s *supervisor) recordEnginesLocked() {
	s.appliedEngines = make(map[string]tailmixprofile.Engine, len(s.runtimes))
	for id, managed := range s.runtimes {
		s.appliedEngines[id] = managed.runtime.Engine
	}
}

func (s *supervisor) enginesChangedLocked() bool {
	if len(s.appliedEngines) != len(s.runtimes) {
		return true
	}
	for id, managed := range s.runtimes {
		if s.appliedEngines[id] != managed.runtime.Engine {
			return true
		}
	}
	return false
}

func usableStatuses(statuses []tailmixprofile.Status) []tailmixprofile.Status {
	out := make([]tailmixprofile.Status, 0, len(statuses))
	for _, status := range statuses {
		if status.BackendState == "" || status.BackendState == "Running" {
			out = append(out, status)
		}
	}
	return out
}

func engineApplyDegraded(engine tailmixprofile.Engine) bool {
	reporter, ok := engine.(interface{ ApplyDegraded() bool })
	return ok && reporter.ApplyDegraded()
}

func (s *supervisor) statusesLocked() []tailmixprofile.Status {
	if s.st.Down {
		return nil
	}
	var statuses []tailmixprofile.Status
	for _, configured := range s.st.Profiles {
		if configured.Disabled || configured.Removed {
			continue
		}
		managed := s.runtimes[configured.ID]
		if managed == nil {
			continue
		}
		status, err := managed.runtime.Engine.Status(s.ctx)
		managed.statusFresh = err == nil
		if err != nil {
			s.lastErrors[configured.ID] = err.Error()
			status = managed.status
		} else {
			managed.status = status
			if !engineApplyDegraded(managed.runtime.Engine) {
				delete(s.lastErrors, configured.ID)
			}
		}
		if status.ProfileID != "" {
			statuses = append(statuses, status)
		}
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].ProfileID < statuses[j].ProfileID })
	return statuses
}

func (s *supervisor) setRoutePreferencesLocked() error {
	for id, managed := range s.runtimes {
		if managed.status.RouteAll {
			continue
		}
		if managed.status.BackendState != "Running" {
			continue
		}
		controller, ok := managed.runtime.Engine.(tailmixprofile.RoutePreferenceController)
		if !ok {
			return fmt.Errorf("profile %q does not support route acceptance", s.nameForIDLocked(id))
		}
		if err := controller.SetRouteAll(s.ctx, true); err != nil {
			s.lastErrors[id] = fmt.Sprintf("set accept-routes: %v", err)
			return fmt.Errorf("enable route acceptance for profile %q: %w", s.nameForIDLocked(id), err)
		}
		managed.status.RouteAll = true
	}
	return nil
}

func (s *supervisor) setExitNodePreferencesLocked(statuses []tailmixprofile.Status) error {
	current := make(map[string]string, len(statuses))
	for _, status := range statuses {
		current[status.ProfileID] = status.ExitNodeID
	}
	for id, managed := range s.runtimes {
		wantID := ""
		var wantIP netip.Addr
		if s.st.ExitNode != nil && s.st.ExitNode.ProfileID == id {
			wantID = s.st.ExitNode.NodeID
			wantIP = s.st.ExitNode.PeerIP
		}
		if current[id] == wantID {
			continue
		}
		if managed.status.BackendState != "Running" {
			continue
		}
		controller, ok := managed.runtime.Engine.(tailmixprofile.ExitNodePreferenceController)
		if !ok {
			if wantID == "" {
				continue
			}
			return fmt.Errorf("profile %q does not support exit nodes", s.nameForIDLocked(id))
		}
		if err := controller.SetExitNodeIP(s.ctx, wantIP); err != nil {
			s.lastErrors[id] = fmt.Sprintf("set exit node: %v", err)
			return fmt.Errorf("set exit node for profile %q: %w", s.nameForIDLocked(id), err)
		}
	}
	return nil
}

func (s *supervisor) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	if s.cancel != nil {
		s.cancel()
	}
	if s.control != nil {
		_ = s.control.Close()
		s.control = nil
	}
	for id := range s.runtimes {
		_ = s.stopProfileLocked(id)
	}
	_ = s.dnsForwarders.Close()
	if s.dnsService != nil {
		_ = s.dnsService.Close()
		s.dnsService = nil
	}
	if s.socksListener != nil {
		_ = s.socksListener.Close()
		s.socksListener = nil
	}
	if s.host != nil {
		if err := s.host.Close(); err != nil {
			err = fmt.Errorf("close host TUN: %w", err)
			fmt.Fprintln(s.cfg.Stderr, err)
			errs = append(errs, err)
		}
		s.host = nil
	}
	if s.profileAPIs != nil {
		_ = s.profileAPIs.Close()
	}
	return errors.Join(errs...)
}

func (s *supervisor) nameForIDLocked(profileID string) string {
	for _, configured := range s.st.Profiles {
		if configured.ID == profileID {
			return profileName(configured)
		}
	}
	return profileID
}

func profileName(configured state.Profile) string {
	if configured.Name != "" {
		return configured.Name
	}
	return configured.ID
}

func randomOpaque(prefix string, byteCount int) (string, error) {
	buffer := make([]byte, byteCount)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buffer), nil
}

func defaultProfileStateDir(storePath, profileID string) string {
	return filepath.Join(filepath.Dir(storePath), "profiles", profileID)
}

func (s *supervisor) configuredByNameLocked(name string) (*state.Profile, error) {
	for i := range s.st.Profiles {
		if profileName(s.st.Profiles[i]) == name {
			return &s.st.Profiles[i], nil
		}
	}
	return nil, controlapi.NewError("profile_not_found", "profile %q not found", name)
}

func (s *supervisor) projectProfileLocked(configured state.Profile) controlapi.Profile {
	kind := configured.Kind
	if kind == "" {
		kind = state.ProfileKindTailscale
	}
	result := controlapi.Profile{
		ID:                 configured.ID,
		Name:               profileName(configured),
		Kind:               kind,
		StateDir:           configured.StateDir,
		Enabled:            !configured.Disabled && !configured.Removed,
		Removed:            configured.Removed,
		AcceptAllRoutes:    configured.AcceptAllRoutes,
		AcceptAllDNSRoutes: configured.AcceptAllDNSRoutes,
		ShieldsUp:          configured.Kind == state.ProfileKindWireGuard && configured.WireGuardShieldsUp,
		LastError:          s.lastErrors[configured.ID],
	}
	switch {
	case configured.Removed:
		result.RuntimeState = "removed"
	case configured.Disabled:
		result.RuntimeState = "disabled"
	case s.st.Down:
		result.RuntimeState = "down"
	default:
		managed := s.runtimes[configured.ID]
		if managed == nil {
			result.RuntimeState = "error"
			break
		}
		status := managed.status
		result.BackendState = status.BackendState
		result.MagicDNSSuffix = status.MagicDNSSuffix
		result.SelfDNSName = status.SelfDNSName
		result.SelfIPs = append([]netip.Addr(nil), status.SelfIPs...)
		result.PeerCount = status.PeerCount
		result.ShieldsUp = status.ShieldsUp
		result.AuthURL = status.AuthURL
		if engineApplyDegraded(managed.runtime.Engine) {
			result.RuntimeState = "error"
		} else if status.BackendState == "Running" {
			result.RuntimeState = "running"
		} else if status.AuthURL != "" || strings.Contains(strings.ToLower(status.BackendState), "needslogin") {
			result.RuntimeState = "needs-login"
		} else if result.LastError != "" {
			result.RuntimeState = "error"
		} else {
			result.RuntimeState = "starting"
		}
		for _, available := range status.AvailableRoutes {
			result.AvailableRoutes = append(result.AvailableRoutes, controlapi.AvailableIPRoute{
				Prefix:        available.Prefix,
				ProfileID:     configured.ID,
				ProfileName:   result.Name,
				PrimaryRouter: available.PrimaryRouter,
			})
		}
		for _, available := range status.DNSRoutes {
			result.AvailableDNSRoutes = append(result.AvailableDNSRoutes, controlapi.AvailableDNSRoute{
				Domain:      routingpolicy.NormalizeDomain(available.Domain),
				ProfileID:   configured.ID,
				ProfileName: result.Name,
				Source:      available.Source,
				Resolvers:   routingpolicy.ResolverResources(available.Resolvers),
			})
		}
		for _, domain := range status.SearchDomains {
			domain = routingpolicy.NormalizeDomain(domain)
			if domain == "" || domain == "." {
				continue
			}
			result.AvailableSearchDomains = append(result.AvailableSearchDomains, controlapi.AvailableSearchDomain{
				Domain:      domain,
				ProfileID:   configured.ID,
				ProfileName: result.Name,
			})
		}
	}
	if kind == state.ProfileKindTailscale {
		if path, err := profilesocket.Path(s.cfg.SocketDir, configured.ID); err == nil {
			result.LocalAPISocket = path
		}
	}
	return result
}

func (s *supervisor) ListProfiles(_ context.Context, all bool) (controlapi.Profiles, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listProfilesLocked(all), nil
}

func (s *supervisor) listProfilesLocked(all bool) controlapi.Profiles {
	result := controlapi.Profiles{}
	for _, configured := range s.st.Profiles {
		if configured.Removed && !all {
			continue
		}
		result.Profiles = append(result.Profiles, s.projectProfileLocked(configured))
	}
	sort.Slice(result.Profiles, func(i, j int) bool { return result.Profiles[i].Name < result.Profiles[j].Name })
	return result
}

func (s *supervisor) GetProfile(_ context.Context, name string) (controlapi.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	configured, err := s.configuredByNameLocked(name)
	if err != nil {
		return controlapi.Profile{}, err
	}
	return s.projectProfileLocked(*configured), nil
}

func (s *supervisor) AddProfile(_ context.Context, request controlapi.AddProfileRequest) (controlapi.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishEventsLocked()
	if err := s.requireDaemonUpLocked(); err != nil {
		return controlapi.Profile{}, err
	}
	before := state.Clone(s.st)
	request.Name = strings.TrimSpace(request.Name)
	if !state.ValidProfileName(request.Name) {
		return controlapi.Profile{}, controlapi.NewError("invalid_request", "invalid profile name %q", request.Name)
	}
	if existing, err := s.configuredByNameLocked(request.Name); err == nil {
		if !existing.Removed {
			return controlapi.Profile{}, controlapi.NewError("profile_exists", "profile %q already exists", request.Name)
		}
		existing.Removed = false
		existing.Disabled = request.Disabled
		if err := s.store.Save(s.st); err != nil {
			s.st = before
			return controlapi.Profile{}, err
		}
		if !existing.Disabled {
			if err := s.startProfileLocked(*existing, request.AuthKey, ""); err != nil {
				s.lastErrors[existing.ID] = err.Error()
			}
		}
		if err := s.reconcileLocked(); err != nil {
			return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
		}
		return s.projectProfileLocked(*existing), nil
	}

	id, err := randomOpaque("p_", 8)
	if err != nil {
		return controlapi.Profile{}, err
	}
	stateDir := strings.TrimSpace(request.StateDir)
	if stateDir == "" {
		stateDir = defaultProfileStateDir(s.store.Path(), id)
	}
	stateDir, err = s.validateNewStateDirLocked(stateDir)
	if err != nil {
		return controlapi.Profile{}, err
	}
	configured := state.Profile{
		ID:       id,
		Name:     request.Name,
		Kind:     state.ProfileKindTailscale,
		StateDir: stateDir,
		Disabled: request.Disabled,
	}
	s.st.Profiles = append(s.st.Profiles, configured)
	state.Normalize(&s.st)
	if err := s.store.Save(s.st); err != nil {
		s.st = before
		return controlapi.Profile{}, err
	}
	if !configured.Disabled {
		if err := s.startProfileLocked(configured, request.AuthKey, ""); err != nil {
			s.lastErrors[configured.ID] = err.Error()
		}
	}
	if err := s.reconcileLocked(); err != nil {
		return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
	}
	return s.projectProfileLocked(configured), nil
}

func (s *supervisor) PatchProfile(_ context.Context, name string, request controlapi.PatchProfileRequest) (controlapi.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishEventsLocked()
	if err := s.requireDaemonUpLocked(); err != nil {
		return controlapi.Profile{}, err
	}
	before := state.Clone(s.st)
	configured, err := s.configuredByNameLocked(name)
	if err != nil {
		return controlapi.Profile{}, err
	}
	restart := false
	if request.Name != nil {
		nextName := strings.TrimSpace(*request.Name)
		if !state.ValidProfileName(nextName) {
			return controlapi.Profile{}, controlapi.NewError("invalid_request", "invalid profile name %q", nextName)
		}
		if other, findErr := s.configuredByNameLocked(nextName); findErr == nil && other.ID != configured.ID {
			return controlapi.Profile{}, controlapi.NewError("profile_exists", "profile %q already exists", nextName)
		}
		var renamedWireGuard *wireguardcfg.Config
		if configured.WireGuard != nil {
			candidate := configured.WireGuard.Clone()
			candidate.Name = nextName
			normalized, normalizeErr := wireguardcfg.NormalizeConfig(candidate)
			if normalizeErr != nil {
				return controlapi.Profile{}, controlapi.NewError("invalid_request", "invalid WireGuard profile name %q", nextName)
			}
			renamedWireGuard = &normalized
		}
		configured.Name = nextName
		if renamedWireGuard != nil {
			configured.WireGuard = renamedWireGuard
		}
	}
	if err := s.store.Save(s.st); err != nil {
		s.st = before
		return controlapi.Profile{}, err
	}
	id := configured.ID
	if restart && !configured.Disabled && !configured.Removed {
		_ = s.stopProfileLocked(id)
		if err := s.reconcileLocked(); err != nil {
			return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
		}
		if err := s.startProfileLocked(*configured, "", ""); err != nil {
			s.lastErrors[id] = err.Error()
		}
	}
	if err := s.reconcileLocked(); err != nil {
		return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
	}
	return s.projectProfileLocked(*configured), nil
}

func (s *supervisor) SetProfileEnabled(_ context.Context, name string, enabled bool) (controlapi.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishEventsLocked()
	if err := s.requireDaemonUpLocked(); err != nil {
		return controlapi.Profile{}, err
	}
	before := state.Clone(s.st)
	configured, err := s.configuredByNameLocked(name)
	if err != nil {
		return controlapi.Profile{}, err
	}
	if configured.Removed {
		return controlapi.Profile{}, controlapi.NewError("profile_not_found", "profile %q is removed; add it to restore it", name)
	}
	if configured.Disabled == !enabled {
		return s.projectProfileLocked(*configured), nil
	}
	configured.Disabled = !enabled
	if err := s.store.Save(s.st); err != nil {
		s.st = before
		return controlapi.Profile{}, err
	}
	if enabled {
		if err := s.startProfileLocked(*configured, "", ""); err != nil {
			s.lastErrors[configured.ID] = err.Error()
		}
	} else {
		if err := s.reconcileLocked(); err != nil {
			return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
		}
		if err := s.stopProfileLocked(configured.ID); err != nil {
			s.lastErrors[configured.ID] = err.Error()
		}
	}
	if err := s.reconcileLocked(); err != nil {
		return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
	}
	return s.projectProfileLocked(*configured), nil
}

func (s *supervisor) RestartProfile(_ context.Context, name string) (controlapi.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishEventsLocked()
	if err := s.requireDaemonUpLocked(); err != nil {
		return controlapi.Profile{}, err
	}
	configured, err := s.configuredByNameLocked(name)
	if err != nil {
		return controlapi.Profile{}, err
	}
	if configured.Disabled || configured.Removed {
		return controlapi.Profile{}, controlapi.NewError("profile_disabled", "profile %q is disabled; enable it instead", name)
	}
	_ = s.stopProfileLocked(configured.ID)
	if err := s.reconcileLocked(); err != nil {
		return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
	}
	if err := s.startProfileLocked(*configured, "", ""); err != nil {
		s.lastErrors[configured.ID] = err.Error()
	}
	if err := s.reconcileLocked(); err != nil {
		return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
	}
	return s.projectProfileLocked(*configured), nil
}

func (s *supervisor) RemoveProfile(_ context.Context, name string, purge bool) (controlapi.Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publishEventsLocked()
	if err := s.requireDaemonUpLocked(); err != nil {
		return controlapi.Profile{}, err
	}
	before := state.Clone(s.st)
	configured, err := s.configuredByNameLocked(name)
	if err != nil {
		return controlapi.Profile{}, err
	}
	if purge && s.profileHasBindingsLocked(configured.ID) {
		return controlapi.Profile{}, controlapi.NewError("profile_has_bindings", "profile %q still has route bindings", name)
	}
	configured.Removed = true
	configured.Disabled = true
	configured.WireGuardShieldsUp = false
	if s.st.ExitNode != nil && s.st.ExitNode.ProfileID == configured.ID {
		s.st.ExitNode = nil
	}
	if err := s.store.Save(s.st); err != nil {
		s.st = before
		return controlapi.Profile{}, err
	}
	if err := s.reconcileLocked(); err != nil {
		return controlapi.Profile{}, controlapi.NewError("reconcile_failed", "%v", err)
	}
	if err := s.stopProfileLocked(configured.ID); err != nil {
		s.lastErrors[configured.ID] = err.Error()
	}
	result := s.projectProfileLocked(*configured)
	if !purge {
		return result, nil
	}
	stateDir := configured.StateDir
	if err := s.validatePurgeLocked(*configured); err != nil {
		return result, err
	}
	if err := os.RemoveAll(stateDir); err != nil {
		return result, controlapi.NewError("purge_failed", "delete profile state %s: %v", stateDir, err)
	}
	id := configured.ID
	s.st.Profiles = deleteProfile(s.st.Profiles, id)
	s.st.Leases = slices.DeleteFunc(s.st.Leases, func(value state.EffectiveLease) bool { return value.ProfileID == id })
	delete(s.lastErrors, id)
	if err := s.store.Save(s.st); err != nil {
		return result, controlapi.NewError("purge_failed", "save purged profile state: %v", err)
	}
	return result, nil
}

func (s *supervisor) profileHasBindingsLocked(profileID string) bool {
	for _, binding := range s.st.IPRouteBindings {
		if binding.ProfileID == profileID {
			return true
		}
	}
	for _, binding := range s.st.DNSRouteBindings {
		if binding.ProfileID == profileID {
			return true
		}
	}
	return false
}

func (s *supervisor) validatePurgeLocked(configured state.Profile) error {
	target, err := filepath.Abs(configured.StateDir)
	if err != nil || strings.TrimSpace(configured.StateDir) == "" {
		return controlapi.NewError("permission_denied", "profile %q has an unsafe state directory", profileName(configured))
	}
	root, err := filepath.Abs(filepath.Join(filepath.Dir(s.store.Path()), "profiles"))
	if err != nil {
		return controlapi.NewError("permission_denied", "resolve allowed profile-state root: %v", err)
	}
	if resolvedRoot, resolveErr := filepath.EvalSymlinks(root); resolveErr == nil {
		root = resolvedRoot
	}
	if resolvedTarget, resolveErr := filepath.EvalSymlinks(target); resolveErr == nil {
		target = resolvedTarget
	}
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return controlapi.NewError("permission_denied", "profile state directory %s is outside allowed root %s", target, root)
	}
	for _, other := range s.st.Profiles {
		if other.ID == configured.ID {
			continue
		}
		otherDir, _ := filepath.Abs(other.StateDir)
		if otherDir == target {
			return controlapi.NewError("permission_denied", "profile state directory %s is shared", target)
		}
	}
	statePath, _ := filepath.Abs(s.store.Path())
	if relativeToTarget, relErr := filepath.Rel(target, statePath); relErr == nil &&
		relativeToTarget != ".." && !strings.HasPrefix(relativeToTarget, ".."+string(filepath.Separator)) {
		return controlapi.NewError("permission_denied", "profile state directory contains daemon state file")
	}
	return nil
}

func (s *supervisor) validateNewStateDirLocked(raw string) (string, error) {
	target, err := filepath.Abs(strings.TrimSpace(raw))
	if err != nil || strings.TrimSpace(raw) == "" || target == string(filepath.Separator) {
		return "", controlapi.NewError("permission_denied", "unsafe profile state directory %q", raw)
	}
	statePath, _ := filepath.Abs(s.store.Path())
	if relative, relErr := filepath.Rel(target, statePath); relErr == nil &&
		relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", controlapi.NewError("permission_denied", "profile state directory cannot contain the daemon state file")
	}
	for _, configured := range s.st.Profiles {
		existing, _ := filepath.Abs(configured.StateDir)
		if existing == target {
			return "", controlapi.NewError("profile_exists", "profile state directory %s is already used by profile %q", target, profileName(configured))
		}
	}
	return target, nil
}

func deleteProfile(profiles []state.Profile, profileID string) []state.Profile {
	out := profiles[:0]
	for _, configured := range profiles {
		if configured.ID != profileID {
			out = append(out, configured)
		}
	}
	return out
}

func (s *supervisor) configureDNSLocked(cfg tailmixdns.LiveConfig) error {
	return s.dnsForwarders.Configure(s.ctx, cfg, func(id string) tailmixdns.ProfileDialer {
		if managed := s.runtimes[id]; managed != nil {
			return managed.runtime.Engine
		}
		return nil
	}, s.dnsService.ConfigureFull)
}

// socksRouter builds the SOCKS view of a plan: the same addresses, routes and
// names the TUN mode installs, dialed through each profile's engine.
func socksRouter(plan networkplan.Plan, statuses []tailmixprofile.Status, runtimes map[string]*managedProfile) (*socksproxy.Router, error) {
	profiles := make([]socksproxy.Profile, 0, len(statuses))
	for _, status := range statuses {
		managed := runtimes[status.ProfileID]
		if managed == nil {
			continue
		}
		profiles = append(profiles, socksproxy.Profile{
			ID:             status.ProfileID,
			MagicDNSSuffix: status.MagicDNSSuffix,
			Dialer:         tailmixprofile.SOCKSDialer{Engine: managed.runtime.Engine},
		})
	}
	var subnetRoutes []socksproxy.SubnetRoute
	for _, entry := range plan.IPPolicy.Exact {
		subnetRoutes = append(subnetRoutes, socksproxy.SubnetRoute{
			Prefix: entry.Prefix, ProfileID: entry.ProfileID, Active: entry.Active, Exact: true,
		})
	}
	for _, entry := range plan.IPPolicy.Imported {
		subnetRoutes = append(subnetRoutes, socksproxy.SubnetRoute{
			Prefix: entry.Prefix, ProfileID: entry.ProfileID, Active: entry.Active,
		})
	}
	var domainRoutes []socksproxy.DomainRoute
	for _, entry := range plan.DNSPolicy.Exact {
		domainRoutes = append(domainRoutes, socksproxy.DomainRoute{
			Suffix: entry.Domain, ProfileID: entry.ProfileID, Active: entry.Active, Exact: true,
		})
	}
	for _, entry := range plan.DNSPolicy.Imported {
		domainRoutes = append(domainRoutes, socksproxy.DomainRoute{
			Suffix: entry.Domain, ProfileID: entry.ProfileID, Active: entry.Active,
		})
	}
	for _, entry := range plan.DNSPolicy.Automatic {
		domainRoutes = append(domainRoutes, socksproxy.DomainRoute{
			Suffix: entry.Domain, ProfileID: entry.ProfileID, Active: entry.Active, Automatic: true,
		})
	}
	if exitProfileID := networkplan.ActiveExitProfile(plan.State, statuses); exitProfileID != "" {
		subnetRoutes = append(subnetRoutes,
			socksproxy.SubnetRoute{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0), ProfileID: exitProfileID, Active: true},
			socksproxy.SubnetRoute{Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0), ProfileID: exitProfileID, Active: true},
		)
		domainRoutes = append(domainRoutes, socksproxy.DomainRoute{
			Suffix: ".", ProfileID: exitProfileID, Active: true, Automatic: true,
		})
	}
	return socksproxy.NewRouterWithPolicies(profiles, plan.ActiveLeases, subnetRoutes, domainRoutes)
}
