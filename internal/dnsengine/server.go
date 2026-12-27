package dnsengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type Servers struct {
	items   []*dns.Server
	failure chan error
	workers sync.WaitGroup
	closing atomic.Bool
}

func (e *Engine) Start() (*Servers, error) {
	group := &Servers{failure: make(chan error, 1)}
	if e == nil {
		return group, nil
	}
	for _, address := range e.listen {
		tcp, err := net.Listen("tcp", address.String())
		if err != nil {
			group.closeBound()
			return nil, err
		}
		udp, err := net.ListenPacket("udp", address.String())
		if err != nil {
			tcp.Close()
			group.closeBound()
			return nil, err
		}
		group.items = append(group.items,
			&dns.Server{Listener: tcp, Handler: e, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxTCPQueries: 32},
			&dns.Server{PacketConn: udp, Handler: e, UDPSize: 4096, WriteTimeout: 3 * time.Second})
	}
	for _, server := range group.items {
		ready := make(chan struct{})
		done := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		group.workers.Go(func() {
			defer close(done)
			if err := server.ActivateAndServe(); err != nil && !group.closing.Load() {
				select {
				case group.failure <- err:
				default:
				}
			}
		})
		select {
		case <-ready:
		case <-done:
			group.closeBound()
			group.workers.Wait()
			return nil, fmt.Errorf("start DNS listener: %w", <-group.failure)
		}
	}
	return group, nil
}

func (s *Servers) closeBound() {
	for _, server := range s.items {
		if server.Listener != nil {
			server.Listener.Close()
		}
		if server.PacketConn != nil {
			server.PacketConn.Close()
		}
	}
}

func (s *Servers) Failure() <-chan error { return s.failure }

func (s *Servers) Close() {
	s.closing.Store(true)
	var workers sync.WaitGroup
	for _, server := range s.items {
		workers.Go(func() { server.Shutdown() })
	}
	workers.Wait()
	s.workers.Wait()
}

func Probe(ctx context.Context, address netip.AddrPort, network, name string, qtype uint16) (*dns.Msg, error) {
	name = dns.Fqdn(name)
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errors.New("invalid DNS name")
	}
	query := new(dns.Msg)
	query.SetQuestion(name, qtype)
	if network == "udp" {
		query.SetEdns0(1232, false)
	}
	client := &dns.Client{Net: network}
	if deadline, ok := ctx.Deadline(); ok {
		client.Timeout = time.Until(deadline)
	}
	response, _, err := client.ExchangeContext(ctx, query, address.String())
	return response, err
}
