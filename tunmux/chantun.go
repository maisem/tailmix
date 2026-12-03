package tunmux

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun"
)

const (
	chanTUNQueueSize = 1024
	chanTUNMTU       = 1280
)

// ChanTUN is a channel-backed TUN shared by the mux and one profile engine.
// Its outbound direction has one queue per host TUN queue, so the engine
// reads them in parallel. Each flow stays on the queue its packets are
// injected on, which preserves per-flow ordering.
type ChanTUN struct {
	inbound  chan Packet
	outbound []chan Packet
	queues   []tun.Queue
	events   chan tun.Event
	closed   chan struct{}
	pool     *packetPool
	name     string
	mtu      int

	closeOnce sync.Once
	sendMu    sync.Mutex
	senders   sync.WaitGroup
	isClosed  bool
}

var _ tun.MultiQueueDevice = (*ChanTUN)(nil)

// NewChanTUN returns a ChanTUN with the given number of outbound queues,
// which must be at least one.
func NewChanTUN(name string, queues int) *ChanTUN {
	return NewChanTUNWithQueueSize(name, queues, chanTUNQueueSize)
}

// NewChanTUNWithQueueSize creates a device with queues bounded outbound
// queues of queueSize packets each. Nonpositive sizes use the default
// capacity.
func NewChanTUNWithQueueSize(name string, queues, queueSize int) *ChanTUN {
	if queues < 1 {
		panic("ChanTUN requires at least one queue")
	}
	if queueSize <= 0 {
		queueSize = chanTUNQueueSize
	}
	t := &ChanTUN{
		inbound:  make(chan Packet, queueSize),
		outbound: make([]chan Packet, queues),
		queues:   make([]tun.Queue, queues),
		events:   make(chan tun.Event, 1),
		closed:   make(chan struct{}),
		pool:     newPacketPool(device.MessageTransportHeaderSize, chanTUNMTU),
		name:     name,
		mtu:      chanTUNMTU,
	}
	for i := range queues {
		t.outbound[i] = make(chan Packet, queueSize)
		t.queues[i] = chanQueue(t.outbound[i])
	}
	t.events <- tun.EventUp
	return t
}

// Queues implements [tun.MultiQueueDevice].
func (t *ChanTUN) Queues() []tun.Queue { return t.queues }

// WriteTo implements [tun.MultiQueueDevice]. Every write queue feeds the
// single inbound channel.
func (t *ChanTUN) WriteTo(_ int, bufs [][]byte, offset int) (int, error) {
	return t.Write(bufs, offset)
}

func (t *ChanTUN) File() *os.File { return nil }

func (t *ChanTUN) Close() error {
	t.closeOnce.Do(func() {
		t.sendMu.Lock()
		t.isClosed = true
		close(t.closed)
		t.sendMu.Unlock()
		t.senders.Wait()
		close(t.inbound)
		for packet := range t.inbound {
			packet.Release()
		}
		for _, outbound := range t.outbound {
			close(outbound)
			for packet := range outbound {
				packet.Release()
			}
		}
	})
	return nil
}

// Read reads the first outbound queue.
func (t *ChanTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	return t.queues[0].Read(slab, packets)
}

// chanQueue is one outbound queue of a ChanTUN.
type chanQueue chan Packet

func (q chanQueue) File() *os.File { return nil }

func (q chanQueue) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	batchSize := min(len(packets), conn.IdealBatchSize)
	if batchSize == 0 {
		return 0, nil
	}
	packet, ok := <-q
	if !ok {
		return 0, io.EOF
	}
	offset := tun.ReadPacketSpacing
	n := 0
	for {
		data := packet.Bytes()
		if len(data) > len(slab)-offset-tun.ReadPacketSpacing {
			packet.Release()
			return n, tun.ErrTooManySegments
		}
		copy(slab[offset:], data)
		packets[n] = tun.ReadPacket{Offset: offset, Size: len(data)}
		offset += len(data) + tun.ReadPacketSpacing
		packet.Release()
		n++
		if n == batchSize {
			return n, nil
		}
		select {
		case packet, ok = <-q:
			if !ok {
				return n, nil
			}
		default:
			return n, nil
		}
	}
}

func (t *ChanTUN) Write(bufs [][]byte, offset int) (int, error) {
	if !t.beginSend() {
		return 0, errors.New("tun closed")
	}
	defer t.senders.Done()
	for _, buf := range bufs {
		data := buf[offset:]
		if len(data) == 0 {
			continue
		}
		packet := t.pool.copy(data)
		select {
		case <-t.closed:
			packet.Release()
			return 0, errors.New("tun closed")
		case t.inbound <- packet:
		default:
			packet.Release()
		}
	}
	return len(bufs), nil
}

// InjectOutbound copies borrowed packet bytes into owned storage and blocks
// until ownership transfers to the outbound queue or the TUN closes. The
// queue index wraps around the queue count; packets of one flow must use one
// queue to keep their order.
func (t *ChanTUN) InjectOutbound(queue int, pkt []byte) error {
	packet := t.pool.copy(pkt)
	if err := t.injectOutboundPacket(queue, packet); err != nil {
		packet.Release()
		return err
	}
	return nil
}

// TryInjectOutbound copies borrowed packet bytes into owned storage and tries
// to transfer ownership to queue without blocking, like [ChanTUN.InjectOutbound].
// It reports whether the transfer succeeded.
func (t *ChanTUN) TryInjectOutbound(queue int, pkt []byte) bool {
	packet := t.pool.copy(pkt)
	if !t.beginSend() {
		packet.Release()
		return false
	}
	defer t.senders.Done()
	select {
	case <-t.closed:
		packet.Release()
		return false
	case t.outboundQueue(queue) <- packet:
		return true
	default:
		packet.Release()
		return false
	}
}

// Inbound returns packets written by the profile engine. Receiving transfers
// ownership to the caller, which must release or forward each Packet.
func (t *ChanTUN) Inbound() <-chan Packet { return t.inbound }

func (t *ChanTUN) outboundQueue(queue int) chan<- Packet {
	return t.outbound[queue%len(t.outbound)]
}

func (t *ChanTUN) injectOutboundPacket(queue int, packet Packet) error {
	return t.injectOutboundPacketContext(context.Background(), queue, packet)
}

func (t *ChanTUN) injectOutboundPacketContext(ctx context.Context, queue int, packet Packet) error {
	if !t.beginSend() {
		return errors.New("tun closed")
	}
	defer t.senders.Done()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.closed:
		return errors.New("tun closed")
	case t.outboundQueue(queue) <- packet:
		return nil
	}
}

func (t *ChanTUN) tryInjectInboundPacket(packet Packet) (bool, error) {
	if !t.beginSend() {
		return false, errors.New("tun closed")
	}
	defer t.senders.Done()
	select {
	case <-t.closed:
		return false, errors.New("tun closed")
	case t.inbound <- packet:
		return true, nil
	default:
		return false, nil
	}
}

func (t *ChanTUN) beginSend() bool {
	t.sendMu.Lock()
	defer t.sendMu.Unlock()
	if t.isClosed {
		return false
	}
	t.senders.Add(1)
	return true
}

func (t *ChanTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *ChanTUN) Name() (string, error)    { return t.name, nil }
func (t *ChanTUN) Events() <-chan tun.Event { return t.events }
func (t *ChanTUN) BatchSize() int           { return conn.IdealBatchSize }
