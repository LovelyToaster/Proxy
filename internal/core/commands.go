package core

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/session"
)

func (s *state) handle(ctx context.Context, command, path string) (any, error) {
	if strings.HasPrefix(command, "logs:") {
		after, err := strconv.ParseUint(strings.TrimPrefix(command, "logs:"), 10, 64)
		if err != nil {
			return nil, err
		}
		return logbuffer.Default.Read(after), nil
	}
	if strings.HasPrefix(command, "stats:") {
		return s.Stats(strings.TrimPrefix(command, "stats:"))
	}
	switch command {
	case "geo-status":
		return s.geoStatus(), nil
	case "geo-update":
		return s.updateGeo(ctx)
	case "dns-status":
		return s.dns.Status(), nil
	case "dns-flush":
		return map[string]bool{"flushed": true}, s.dns.Flush()
	}
	if command == "reload" {
		generation, err := s.reload(path)
		return map[string]uint64{"generation": generation}, err
	}
	var udp session.Stats
	if command == "status" {
		udp = s.udpStats()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch command {
	case "status":
		connected := make(map[string]uint64, len(s.connected))
		for name, count := range s.connected {
			connected[name] = count
		}
		result := map[string]any{"state": "running", "generation": s.generation, "capture": s.cfg.Capture.Mode, "capture_state": s.captureState(s.cfg.Capture.Mode), "active_tcp": len(s.active), "connected": connected, "udp": udp, "tcp": s.tcpStats()}
		if s.captureStats != nil {
			result["capture_stats"] = s.captureStats()
		}
		return result, nil
	case "connections":
		items := make([]connection, 0, len(s.active))
		for _, item := range s.active {
			items = append(items, item)
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
		return items, nil
	case "stop":
		return map[string]string{"state": "stopping"}, nil
	default:
		return nil, fmt.Errorf("unknown IPC command %q", command)
	}
}
