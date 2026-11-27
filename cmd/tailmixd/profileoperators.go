package main

import (
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/maisem/tailmix/operator"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/localapi"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
)

// operatorSplit gives tailmix operators full access to a profile's LocalAPI.
//
// Tailscale's ipnserver grants write access only to root and to the single
// user in the profile's OperatorUser pref, which cannot express several users
// or groups. Connections from a non-root tailmix operator are served by a
// LocalAPI handler with full access; all other connections, including root,
// go to ipnserver unchanged through others. The operator set is read for each
// connection, so changes apply to the next connection.
type operatorSplit struct {
	raw       net.Listener
	others    *connQueue
	operators *connQueue
	http      *http.Server
	closeOnce sync.Once
}

func splitOperators(raw net.Listener, ops *atomic.Pointer[operator.Set], backend *ipnlocal.LocalBackend, logf logger.Logf) *operatorSplit {
	handler := localapi.NewHandler(localapi.HandlerConfig{
		Actor:    ipnauth.Self,
		Backend:  backend,
		Logf:     logf,
		LogID:    logid.PublicID{},
		EventBus: backend.Sys().Bus.Get(),
	})
	handler.PermitRead, handler.PermitWrite, handler.PermitCert = true, true, true
	s := &operatorSplit{
		raw:       raw,
		others:    newConnQueue(raw.Addr()),
		operators: newConnQueue(raw.Addr()),
		http:      &http.Server{Handler: handler},
	}
	go s.http.Serve(s.operators)
	go func() {
		for {
			conn, err := raw.Accept()
			if err != nil {
				s.others.fail(err)
				return
			}
			creds, err := operator.PeerCreds(conn)
			if err == nil && creds.UID != 0 && ops.Load().Allows(creds) {
				s.operators.push(conn)
			} else {
				s.others.push(conn)
			}
		}
	}()
	return s
}

func (s *operatorSplit) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.raw.Close()
		s.others.Close()
		_ = s.http.Close()
	})
	return err
}

// connQueue is a net.Listener fed with already accepted connections.
type connQueue struct {
	addr   net.Addr
	conns  chan net.Conn
	mu     sync.Mutex
	err    error
	closed chan struct{}
}

func newConnQueue(addr net.Addr) *connQueue {
	return &connQueue{addr: addr, conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (q *connQueue) push(c net.Conn) {
	select {
	case q.conns <- c:
	case <-q.closed:
		_ = c.Close()
	}
}

func (q *connQueue) fail(err error) {
	q.mu.Lock()
	if q.err == nil {
		q.err = err
	}
	q.mu.Unlock()
	q.Close()
}

func (q *connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.closed:
		q.mu.Lock()
		defer q.mu.Unlock()
		if q.err != nil {
			return nil, q.err
		}
		return nil, net.ErrClosed
	}
}

func (q *connQueue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case <-q.closed:
	default:
		close(q.closed)
	}
	return nil
}

func (q *connQueue) Addr() net.Addr { return q.addr }
