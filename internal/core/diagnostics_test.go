package core

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy.local/m0/internal/ipc"
	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/web"
)

func TestRecoveryDiagnosticsReloadFailure(t *testing.T) {
	previous := logging.Status().Current
	_, _ = logging.SetTemporaryLevel("debug")
	defer func() { _, _ = logging.SetTemporaryLevel(previous) }()
	start := logbuffer.Default.Read(0).Next
	s := &state{generation: 7}
	if _, err := s.reload(filepath.Join(t.TempDir(), "private-config.yaml")); err == nil {
		t.Fatal("missing config was reloaded")
	}
	entries := logbuffer.Default.Read(start).Entries
	if len(entries) != 1 || entries[0].Level != "debug" || !strings.Contains(entries[0].Text, "generation=7 stage=read_config") {
		t.Fatalf("expected debug reload failure details, got %v", entries)
	}
	if strings.Contains(entries[0].Text, "private-config.yaml") {
		t.Fatalf("diagnostic exposed the config path: %s", entries[0].Text)
	}
}

func TestGuardCumulativeCaptureDropsInStatus(t *testing.T) {
	s := &state{udp: session.NewUDP(nil)}
	defer s.udp.Close()
	for _, total := range []uint64{7, 7, 9} {
		s.captureUDPDrops = func() (uint64, error) { return total, nil }
		if got := s.udpStats().CaptureDropped; got == nil || *got != total {
			t.Fatalf("capture drops = %v, want %d", got, total)
		}
	}
	s.captureUDPDrops = func() (uint64, error) { return 9, errors.New("dropped counter unavailable") }
	if got := s.udpStats().CaptureDropped; got != nil {
		t.Fatalf("status published incomplete capture drops: %d", *got)
	}
}

func TestStopAndStatusDuringGeoDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	downloading := make(chan struct{})
	downloadDone := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(downloading)
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
		close(downloadDone)
	}))
	defer upstream.Close()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "proxy.yaml")
	runtime := filepath.Join(dir, "run")
	config := "outbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\ngeo:\n  geoip: {url: \"\"}\n  geosite:\n    url: " + upstream.URL + "\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- ServeReady(ctx, configPath, runtime, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("service did not start")
	}
	update := make(chan error, 1)
	go func() { _, err := ipc.Call(ctx, runtime, "geo-update"); update <- err }()
	select {
	case <-downloading:
	case err := <-update:
		t.Fatalf("download did not start: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// With one Geo update holding the update lock, three reloads can wait and
	// the fourth must use the busy response without taking a query slot.
	reloads := make(chan error, 4)
	for range cap(reloads) {
		go func() { _, err := ipc.Call(ctx, runtime, "reload"); reloads <- err }()
	}
	select {
	case err := <-reloads:
		if err == nil || err.Error() != ipc.ErrBusy.Error() {
			t.Fatalf("saturated update queue: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("slow updates did not report a full queue")
	}

	queryCtx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	status, err := ipc.Call(queryCtx, runtime, "status")
	if err != nil {
		t.Fatal(err)
	}
	var result struct{ Generation int }
	if err := json.Unmarshal(status, &result); err != nil || result.Generation != 1 {
		t.Fatalf("status: %s, %v", status, err)
	}
	stopped, err := ipc.Call(queryCtx, runtime, "stop")
	if err != nil || string(stopped) != "{\"state\":\"stopping\"}" {
		t.Fatalf("stop: %s, %v", stopped, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-queryCtx.Done():
		t.Fatal("shutdown did not drain management requests")
	}
	select {
	case <-downloadDone:
	case <-queryCtx.Done():
		t.Fatal("shutdown did not cancel the download")
	}
	if err := <-update; err == nil {
		t.Fatal("interrupted download succeeded")
	}
	for range cap(reloads) - 1 {
		if err := <-reloads; err == nil {
			t.Fatal("queued reload published during shutdown")
		}
	}
}

func TestReadOnlyIPCClosesSlowClients(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	service := &state{}
	done := make(chan struct{})
	go func() { service.serveIPC(ctx, listener, "", cancel, true, nil); close(done) }()
	slow, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if err := json.NewEncoder(conn).Encode(ipc.Request{Version: ipc.Version, Command: "stop"}); err != nil {
		t.Fatal(err)
	}
	var response ipc.Response
	if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" || ctx.Err() != nil {
		t.Fatalf("unauthorized stop: %+v, %v", response, err)
	}
	cancel()
	listener.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("slow client was not drained")
	}
	_ = slow.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := slow.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("slow client still connected: %v", err)
	}
}

func TestTCPRejectionCountersSurviveReload(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	fixture, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := fixture.Addr().String()
	fixture.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	dir := t.TempDir()
	path, runtime := filepath.Join(dir, "proxy.yaml"), filepath.Join(dir, "run")
	cfg := "listeners:\n  - {network: tcp, address: \"" + address + "\", target: \"" + target.Addr().String() +
		"\"}\nnetwork:\n  max_connections: 1\noutbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\n"
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- ServeReady(ctx, path, runtime, func() { close(ready) }) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("service did not stop")
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	first := dial()
	_ = target.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	upstream, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	for range 2 {
		rejected := dial()
		_ = rejected.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := rejected.Read(make([]byte, 1)); err == nil {
			t.Fatal("over-limit connection was accepted")
		} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Fatal("over-limit connection was left open")
		}
	}
	if _, err := ipc.Call(ctx, runtime, "reload"); err != nil {
		t.Fatal(err)
	}
	first.Close()
	upstream.Close()
	readStatus := func() (int, web.TCPErrors) {
		t.Helper()
		var payload struct {
			Active int `json:"active_tcp"`
			TCP    web.TCPErrors
		}
		reply, err := ipc.Call(ctx, runtime, "status")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(reply, &payload); err != nil {
			t.Fatal(err)
		}
		return payload.Active, payload.TCP
	}
	for {
		active, counters := readStatus()
		if counters.LimitRejected != 2 || counters.RelayFailed != 0 {
			t.Fatalf("after reload: %+v", counters)
		}
		if active == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("connection did not release")
		case <-time.After(10 * time.Millisecond):
		}
	}
	target.Close()
	last := dial()
	_ = last.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = last.Read(make([]byte, 1))
	_, counters := readStatus()
	if counters.LimitRejected != 2 || counters.DialFailed != 1 {
		t.Fatalf("after failed dial: %+v", counters)
	}
}

func TestUDPReloadRetainsExistingAssociation(t *testing.T) {
	first, readFirst := startUDPRelay(t)
	second, readSecond := startUDPRelay(t)
	fixture, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	address := fixture.LocalAddr().(*net.UDPAddr).AddrPort()
	fixture.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	directory := t.TempDir()
	path, runtime := filepath.Join(directory, "proxy.yaml"), filepath.Join(directory, "run")
	writeConfig := func(relay string) {
		t.Helper()
		cfg := "log: debug\nnetwork: {udp_timeout: 1500ms}\nlisteners:\n" +
			"  - {network: udp, address: \"" + address.String() + "\", target: \"127.0.0.1:9999\"}\n" +
			"outbounds:\n  proxy: {type: socks5, udp: true, address: \"" + relay + "\"}\n" +
			"routing:\n  rules:\n    - outbound: proxy\n"
		if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(first)
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- ServeReady(ctx, path, runtime, func() { close(ready) }) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(4 * time.Second):
			t.Error("service did not stop")
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	client := func() *net.UDPConn {
		t.Helper()
		conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(address))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	old, fresh := client(), client()
	send := func(conn *net.UDPConn, payload string) {
		t.Helper()
		if _, err := conn.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	send(old, "old-before")
	readFirst("old-before")
	writeConfig(second)
	if msg, err := ipc.Call(ctx, runtime, "reload"); err != nil || string(msg) != "{\"generation\":2}" {
		t.Fatalf("reload: %s, %v", msg, err)
	}
	send(old, "old-after")
	readFirst("old-after")
	send(fresh, "new-after")
	readSecond("new-after")

	logs, err := ipc.Call(ctx, runtime, "logs:0")
	if err != nil || !strings.Contains(string(logs), "rule=proxy selected=proxy generation=2 actual=proxy generation=1") ||
		!strings.Contains(string(logs), "rule=proxy selected=proxy generation=2 actual=proxy generation=2") {
		t.Fatalf("report did not identify selected and actual generations: %v", err)
	}
	for {
		var stats struct {
			UDP struct {
				Active       int
				PendingBytes int64 `json:"pending_bytes"`
			}
		}
		msg, err := ipc.Call(ctx, runtime, "status")
		if err != nil || json.Unmarshal(msg, &stats) != nil {
			t.Fatalf("status: %s, %v", msg, err)
		}
		if stats.UDP.Active == 0 && stats.UDP.PendingBytes == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("old sessions did not expire")
		case <-time.After(30 * time.Millisecond):
		}
	}
	send(old, "old-peer-reopened")
	readSecond("old-peer-reopened")
}

func startUDPRelay(t *testing.T) (string, func(string)) {
	t.Helper()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	relayPort := uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				var request [10]byte
				if _, err := io.ReadFull(conn, request[:3]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				if _, err := io.ReadFull(conn, request[:]); err != nil || request[1] != 3 {
					return
				}
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], relayPort)
				_, _ = conn.Write(reply)
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return tcp.Addr().String(), func(payload string) {
		t.Helper()
		_ = udp.SetReadDeadline(time.Now().Add(time.Second))
		var wire [128]byte
		n, _, err := udp.ReadFromUDP(wire[:])
		if err != nil || !strings.HasSuffix(string(wire[:n]), payload) {
			t.Fatalf("relay received %x, %v; want payload %q", wire[:n], err, payload)
		}
	}
}
