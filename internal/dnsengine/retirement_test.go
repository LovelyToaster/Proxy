package dnsengine

import (
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/miekg/dns"
)

type trackedUpstream struct {
	*mockUpstream
	closed atomic.Int32
}

func (u *trackedUpstream) Close() error {
	u.closed.Add(1)
	return nil
}

func TestRetiredUpstreamDuringClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		old := &trackedUpstream{mockUpstream: &mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
			close(entered)
			<-release
			return generationReply(q, 1), nil
		}}}
		e := newTestEngine(old, staleOptions{})
		q := new(dns.Msg).SetQuestion("retire.test.", dns.TypeA)
		answer := make(chan *dns.Msg, 1)
		go func() { answer <- e.handle(q.Copy()) }()
		<-entered
		if err := e.Flush(); err != nil {
			t.Fatal(err)
		}
		next := &trackedUpstream{mockUpstream: &mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) { return generationReply(q, 2), nil }}}
		e.Replace(newTestEngine(next, staleOptions{}))
		done := make(chan error, 1)
		go func() { done <- e.Close() }()
		synctest.Wait()
		if old.closed.Load() != 0 || len(done) != 0 {
			t.Fatal("close did not wait for old request")
		}
		late := &trackedUpstream{mockUpstream: next.mockUpstream}
		ready := make(chan struct{}, 2)
		replaced := make(chan struct{})
		go func() { ready <- struct{}{}; e.Replace(newTestEngine(late, staleOptions{})); close(replaced) }()
		flushed := make(chan error, 1)
		go func() { ready <- struct{}{}; flushed <- e.Flush() }()
		// Replace 和 Flush 等待持久化互斥锁，不能用 synctest.Wait 等待互斥锁阻塞。
		<-ready
		<-ready
		close(release)
		if reply := <-answer; reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatal(reply)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		<-replaced
		if err := <-flushed; err == nil {
			t.Fatal("flush succeeded after shutdown")
		}
		if old.closed.Load() != 1 || next.closed.Load() != 1 || late.closed.Load() != 1 {
			t.Fatalf("close counts %d %d %d", old.closed.Load(), next.closed.Load(), late.closed.Load())
		}
		if reply := e.handle(q); reply.Rcode != dns.RcodeServerFailure {
			t.Fatal("query accepted after shutdown")
		}
	})
}
