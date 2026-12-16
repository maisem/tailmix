package tunmux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun"

	"github.com/maisem/tailmix/effectiveip"
	"github.com/maisem/tailmix/packetmap"
	tspacket "tailscale.com/net/packet"
	"tailscale.com/types/logger"
)

type Mux struct {
	host     tun.Device
	pool     *packetPool
	mapper   atomic.Pointer[packetmap.Mapper]
	local    LocalPacketHandler
	logf     logger.Logf
	activity *effectiveip.ActivityTracker

	mu          sync.RWMutex
	profiles    map[string]*ChanTUN
	workers     map[string]profileWorker
	runCtx      context.Context
	errCh       chan error
	workersDone sync.WaitGroup
}

type profileWorker struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// LocalPacketHandler terminates packets addressed to a service implemented
// inside the shared TUN. HandlePacket reports whether it consumed pkt.
type LocalPacketHandler interface {
	HandlePacket(pkt []byte) bool
	Outbound() <-chan []byte
	Err() error
}

func NewMux(host tun.Device, profiles map[string]*ChanTUN, mapper *packetmap.Mapper, logf logger.Logf) *Mux {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if mapper == nil {
		mapper = packetmap.New(packetmap.Table{})
	}
	m := &Mux{
		host:     host,
		pool:     newPacketPool(device.MessageTransportHeaderSize, chanTUNMTU),
		profiles: make(map[string]*ChanTUN, len(profiles)),
		workers:  map[string]profileWorker{},
		logf:     logf,
	}
	for profileID, profileTun := range profiles {
		m.profiles[profileID] = profileTun
	}
	m.mapper.Store(mapper)
	return m
}

// SetMapper atomically replaces the packet mapping used for subsequent
// packets. In-flight packets finish with the previous immutable mapper.
func (m *Mux) SetMapper(mapper *packetmap.Mapper) {
	if mapper == nil {
		panic("nil packet mapper")
	}
	m.mapper.Store(mapper)
}

// SetLocalPacketHandler installs h. It must be called before Run.
func (m *Mux) SetLocalPacketHandler(h LocalPacketHandler) {
	m.local = h
}

// SetActivityTracker records host packets that the mapper refuses, so a
// dormant target that is still being addressed keeps its lease. It must be
// called before Run. Ordinary mapped traffic is never parsed twice.
func (m *Mux) SetActivityTracker(activity *effectiveip.ActivityTracker) {
	m.activity = activity
}

func (m *Mux) observeDroppedOutbound(pkt []byte) {
	if m.activity == nil {
		return
	}
	var parsed tspacket.Parsed
	parsed.Decode(pkt)
	if parsed.IPVersion != 0 {
		m.activity.ObserveOutbound(parsed.Dst.Addr())
	}
}

func (m *Mux) AddProfile(profileID string, profileTun *ChanTUN) error {
	if profileID == "" || profileTun == nil {
		return fmt.Errorf("profile ID and TUN are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.profiles[profileID]; ok {
		return fmt.Errorf("profile %q already has a TUN", profileID)
	}
	if m.runCtx != nil && m.runCtx.Err() != nil {
		return fmt.Errorf("TUN mux is stopped")
	}
	m.profiles[profileID] = profileTun
	if m.runCtx != nil {
		m.startProfileWorkerLocked(profileID, profileTun)
	}
	return nil
}

func (m *Mux) RemoveProfile(profileID string) {
	m.mu.Lock()
	delete(m.profiles, profileID)
	worker, ok := m.workers[profileID]
	if ok {
		delete(m.workers, profileID)
		worker.cancel()
	}
	m.mu.Unlock()
	if ok {
		<-worker.done
	}
}

// Run forwards packets until ctx is canceled or a worker fails.
// It closes hostOwner to unblock I/O and joins all workers before returning.
// hostOwner must close the host device, including any associated route
// cleanup, and must tolerate repeated Close calls. The caller retains
// ownership of profile TUN devices.
func (m *Mux) Run(ctx context.Context, hostOwner io.Closer) (retErr error) {
	runCtx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	if m.runCtx != nil {
		m.mu.Unlock()
		cancel()
		return fmt.Errorf("TUN mux is already running")
	}
	m.runCtx = runCtx
	m.errCh = make(chan error, 1)
	m.workersDone.Go(func() { m.workerResult(runCtx, m.runHostToProfiles(runCtx)) })
	if m.local != nil {
		m.workersDone.Go(func() { m.workerResult(runCtx, m.runLocalToHost(runCtx)) })
	}
	for profileID, profileTun := range m.profiles {
		m.startProfileWorkerLocked(profileID, profileTun)
	}
	errCh := m.errCh
	m.mu.Unlock()
	defer func() {
		// No future AddProfile can launch a worker after cancellation. Closing
		// host first releases both native reads and native writes before joins.
		m.mu.Lock()
		cancel()
		m.mu.Unlock()
		retErr = errors.Join(retErr, hostOwner.Close())
		m.workersDone.Wait()
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

func (m *Mux) workerResult(ctx context.Context, err error) {
	select {
	case m.errCh <- err:
	case <-ctx.Done():
	}
}

func (m *Mux) startProfileWorkerLocked(profileID string, profileTun *ChanTUN) {
	workerCtx, cancel := context.WithCancel(m.runCtx)
	done := make(chan struct{})
	m.workers[profileID] = profileWorker{cancel: cancel, done: done}
	m.workersDone.Go(func() {
		defer close(done)
		err := m.runProfileToHost(workerCtx, profileID, profileTun)
		if err == nil || workerCtx.Err() != nil {
			return
		}
		m.workerResult(workerCtx, err)
	})
}

// HostQueues returns the number of host TUN queues. A profile TUN with as
// many queues gives each host queue its own profile queue.
func (m *Mux) HostQueues() int {
	return len(tun.QueuesOf(m.host))
}

// runHostToProfiles reads every queue of the host TUN. The kernel spreads
// outbound flows across a multi-queue TUN, so a queue left unread silently
// drops the flows hashed to it. Packets read from host queue i go to profile
// queue i, so the profile engine reads them in parallel and each flow keeps
// the order the kernel gave it. It returns after the first queue fails, or
// once every queue has stopped cleanly.
func (m *Mux) runHostToProfiles(ctx context.Context) error {
	mtu, err := m.host.MTU()
	if err != nil {
		return fmt.Errorf("read host TUN MTU: %w", err)
	}
	queues := tun.QueuesOf(m.host)
	errs := make(chan error, len(queues))
	for i, q := range queues {
		go func() { errs <- m.runHostQueue(ctx, i, q, mtu) }()
	}
	for range queues {
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}

func (m *Mux) runHostQueue(ctx context.Context, queue int, q tun.Queue, mtu int) error {
	batchSize := max(1, m.host.BatchSize())
	slab := make([]byte, batchSize*(mtu+tun.ReadPacketSpacing)+tun.ReadPacketSpacing)
	packets := make([]tun.ReadPacket, batchSize)

	for {
		n, readErr := q.Read(slab, packets)
		for _, readPacket := range packets[:n] {
			packet := m.pool.copy(slab[readPacket.Offset : readPacket.Offset+readPacket.Size])
			pkt := packet.Bytes()
			if m.local != nil && m.local.HandlePacket(pkt) {
				packet.Release()
				continue
			}
			_, route, err := m.mapper.Load().Outbound(pkt)
			if err != nil {
				m.observeDroppedOutbound(pkt)
				m.logf("drop outbound packet: %v", err)
				packet.Release()
				continue
			}
			m.mu.RLock()
			profileTun := m.profiles[route.ProfileID]
			m.mu.RUnlock()
			if profileTun == nil {
				m.logf("drop outbound packet: missing profile TUN %q", route.ProfileID)
				packet.Release()
				continue
			}
			// Forwarded connections can carry an MSS sized for a larger
			// MTU than the path through the profile; see clampTCPMSS.
			clampTCPMSS(pkt, min(mtu, profileTun.mtu))
			if err := profileTun.injectOutboundPacketContext(ctx, queue, packet); err != nil {
				packet.Release()
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("inject outbound packet into profile %q: %w", route.ProfileID, err)
			}
		}
		if readErr != nil && !errors.Is(readErr, tun.ErrTooManySegments) {
			if ctx.Err() != nil || readErr == io.EOF {
				return nil
			}
			return fmt.Errorf("read host TUN: %w", readErr)
		}
	}
}

func (m *Mux) runLocalToHost(ctx context.Context) error {
	batchSize := max(1, m.host.BatchSize())
	packets := make([]Packet, 0, batchSize)
	bufs := make([][]byte, 0, batchSize)
	outbound := m.local.Outbound()
	for {
		packets = packets[:0]
		select {
		case <-ctx.Done():
			return nil
		case pkt, ok := <-outbound:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				if err := m.local.Err(); err != nil {
					return fmt.Errorf("local packet handler: %w", err)
				}
				return fmt.Errorf("local packet handler stopped")
			}
			packets = append(packets, m.pool.copy(pkt))
		}

		closed := false
	drain:
		for len(packets) < batchSize {
			select {
			case pkt, ok := <-outbound:
				if !ok {
					closed = true
					break drain
				}
				packets = append(packets, m.pool.copy(pkt))
			default:
				break drain
			}
		}

		bufs = bufs[:0]
		var offset int
		for i := range packets {
			var buf []byte
			buf, offset = packets[i].writeBuffer()
			bufs = append(bufs, buf)
		}
		_, err := m.host.Write(bufs, offset)
		for i := range packets {
			packets[i].Release()
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("write local service packet to host TUN: %w", err)
		}
		if closed {
			if ctx.Err() != nil {
				return nil
			}
			if err := m.local.Err(); err != nil {
				return fmt.Errorf("local packet handler: %w", err)
			}
			return fmt.Errorf("local packet handler stopped")
		}
	}
}

func (m *Mux) runProfileToHost(ctx context.Context, profileID string, profileTun *ChanTUN) error {
	// Clamp to the smaller of the two MTUs. If the host MTU cannot be read,
	// the profile tunnel's MTU still bounds the path; failing here instead
	// would stop the whole mux when a profile is added.
	clampMTU := profileTun.mtu
	if hostMTU, err := m.host.MTU(); err == nil {
		clampMTU = min(hostMTU, clampMTU)
	}
	batchSize := max(1, m.host.BatchSize())
	packets := make([]Packet, 0, batchSize)
	accepted := make([]Packet, 0, batchSize)
	bufs := make([][]byte, 0, batchSize)
	inbound := profileTun.Inbound()
	for {
		packets = packets[:0]
		select {
		case <-ctx.Done():
			return nil
		case packet, ok := <-inbound:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("profile %q TUN inbound channel closed", profileID)
			}
			packets = append(packets, packet)
		}

		closed := false
	drain:
		for len(packets) < batchSize {
			select {
			case packet, ok := <-inbound:
				if !ok {
					closed = true
					break drain
				}
				packets = append(packets, packet)
			default:
				break drain
			}
		}

		accepted = accepted[:0]
		bufs = bufs[:0]
		var offset int
		for i := range packets {
			packet := packets[i]
			if _, err := m.mapper.Load().Inbound(profileID, packet.Bytes()); err != nil {
				m.logf("drop inbound packet from profile %q: %v", profileID, err)
				packet.Release()
				continue
			}
			// Clamp SYN-ACKs too, so hosts behind tailmix0 do not depend
			// on ICMP "packet too big" for what they send.
			clampTCPMSS(packet.Bytes(), clampMTU)
			buf, packetOffset := packet.writeBuffer()
			offset = packetOffset
			accepted = append(accepted, packet)
			bufs = append(bufs, buf)
		}
		if len(bufs) > 0 {
			_, err := m.host.Write(bufs, offset)
			for i := range accepted {
				accepted[i].Release()
			}
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("write inbound packet from profile %q to host TUN: %w", profileID, err)
			}
		}
		if closed {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("profile %q TUN inbound channel closed", profileID)
		}
	}
}
