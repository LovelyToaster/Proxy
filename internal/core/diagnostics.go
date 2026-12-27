package core

import (
	"errors"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/web"
)

func (s *state) tcpStats() web.TCPErrors {
	return web.TCPErrors{
		LimitRejected: s.tcpRejected.Load(), RoutingFailed: s.tcpRoutingFailed.Load(),
		PrepareFailed: s.tcpPrepareFailed.Load(), DialFailed: s.tcpDialFailed.Load(), RelayFailed: s.tcpRelayFailed.Load(),
	}
}

func (s *state) udpStats() session.Stats {
	udp := s.udp.Stats()
	if s.kernelUDPDrops != nil {
		if drops, err := s.kernelUDPDrops(); err == nil {
			udp.KernelDropped = &drops
		}
	}
	if s.captureUDPDrops != nil {
		if drops, err := s.captureUDPDrops(); err == nil {
			udp.CaptureDropped = &drops
		}
	}
	return udp
}

func (s *state) Errors() (web.ErrorsData, error) {
	dns := s.dns.Status()
	udp := s.udpStats()
	return web.ErrorsData{
		StartedAt: s.startedAt, SampledAt: time.Now(),
		TCP: s.tcpStats(), DNSEnabled: dns.Enabled, DNSFailures: dns.Failures,
		UDP: web.UDPErrors{
			Drops: udp.Drops, Failures: udp.Failures, Dropped: udp.Dropped,
			PendingBytes: udp.PendingBytes, PendingLimit: udp.PendingLimit,
			KernelDropped: udp.KernelDropped, CaptureDropped: udp.CaptureDropped,
		},
	}, nil
}

func (s *state) captureState(mode string) string {
	guard := s.captureGuard.Load()
	if guard == nil && mode != "" && mode != "off" {
		return capture.StateWaitingUpstream
	}
	return guard.State()
}

func (s *state) Logs(after uint64) logbuffer.Snapshot {
	return logbuffer.Default.Read(after)
}

func (s *state) LogLevel() logging.LevelStatus {
	return logging.Status()
}

func (s *state) SetLogLevel(level string) (logging.LevelStatus, error) {
	status, err := logging.SetTemporaryLevel(level)
	if err != nil {
		return status, err
	}
	logging.Infof("log level updated: configured=%s current=%s temporary=%v", status.Configured, status.Current, status.Temporary)
	return status, nil
}

func (s *state) FlushDNS() error {
	if s.dns == nil {
		return errors.New("DNS is disabled")
	}
	if err := s.dns.Flush(); err != nil {
		return errors.New("内存缓存已清空，磁盘缓存删除失败，请检查文件权限或占用情况")
	}
	return nil
}

func (s *state) Reload() error {
	_, err := s.reload(s.configPath)
	var restart restartRequired
	if err != nil && !errors.As(err, &restart) {
		return errors.New("重载失败，请执行 proxy config check 检查配置，并查看服务日志")
	}
	return err
}
