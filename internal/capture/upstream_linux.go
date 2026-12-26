package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/outbound"
)

type linuxGuardInput struct {
	Capture   config.Capture
	Upstreams []outbound.LocalUpstream
}

type upstreamGroup struct {
	Path  string
	Inode uint64
}

func localUpstreamEndpoints(c config.Capture, resolver *net.Resolver, outbounds map[string]config.Outbound) ([]outbound.LocalUpstream, error) {
	if !isHostScope(c) || !capturesLocal(c) {
		return nil, nil
	}
	local, err := outbound.InterfaceAddresses()
	if err != nil {
		return nil, err
	}
	if resolver == nil {
		d := Dialer(c)
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, network, address)
		}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return local.LocalUpstreams(ctx, resolver, outbounds, true)
}

func parseSocketGroups(output string, endpoint netip.AddrPort) ([]string, error) {
	var groups []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		host, portText, err := net.SplitHostPort(fields[3])
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || uint16(port) != endpoint.Port() {
			continue
		}
		host = strings.Trim(host, "[]")
		if host != "*" {
			ip, err := netip.ParseAddr(host)
			if err != nil || !ip.IsUnspecified() && ip.Unmap().WithZone("") != endpoint.Addr() {
				continue
			}
		}
		if endpoint.Addr().Is4() && slices.Contains(fields[5:], "v6only:1") {
			continue
		}
		group := ""
		for _, field := range fields[5:] {
			if strings.HasPrefix(field, "cgroup:") {
				group = strings.TrimPrefix(field, "cgroup:")
			}
		}
		if group == "" {
			return nil, fmt.Errorf("%w: listener has no cgroup v2 identity", errUpstreamUnavailable)
		}
		if !slices.Contains(groups, group) {
			groups = append(groups, group)
		}
	}
	return groups, nil
}

func validateUpstreamGroup(path, self string) error {
	if !strings.HasPrefix(path, "/") || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n\t ") || path == "/" || path == self {
		return errors.New("local upstream needs a dedicated service/container cgroup, distinct from proxy")
	}
	base := filepath.Base(path)
	if !(strings.HasSuffix(base, ".service") || strings.HasPrefix(base, "docker-") && strings.HasSuffix(base, ".scope")) {
		return errors.New("local upstream is in a shared/unsupported cgroup; run it as a dedicated systemd service or Docker container")
	}
	return nil
}

var errUpstreamUnavailable = errors.New("local upstream is not ready")

func discoverUpstreamGroups(upstreams []outbound.LocalUpstream) ([]upstreamGroup, error) {
	if len(upstreams) == 0 {
		return nil, nil
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return nil, errors.New("automatic local upstream bypass requires cgroup v2")
	}
	ss := ""
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(dir, "ss")
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 {
			ss = p
			break
		}
	}
	if ss == "" {
		return nil, errors.New("automatic local upstream bypass requires iproute2 ss --cgroup")
	}
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	self := ""
	for _, line := range strings.Split(string(own), "\n") {
		if strings.HasPrefix(line, "0::") {
			self = strings.TrimPrefix(line, "0::")
		}
	}
	outputs := map[bool]string{}
	readSockets := func(ipv6 bool) (string, error) {
		if output, ok := outputs[ipv6]; ok {
			return output, nil
		}
		flag := "-4"
		if ipv6 {
			flag = "-6"
		}
		data, err := command(ss, "", "-H", flag, "-lnt", "--cgroup", "-e")
		if err != nil {
			return "", err
		}
		outputs[ipv6] = string(data)
		return outputs[ipv6], nil
	}
	return selectUpstreamGroups(upstreams, readSockets, func(path string) (upstreamGroup, error) {
		if err := validateUpstreamGroup(path, self); err != nil {
			return upstreamGroup{}, err
		}
		info, err := os.Stat(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(path, "/")))
		if errors.Is(err, os.ErrNotExist) {
			return upstreamGroup{}, fmt.Errorf("%w: listener cgroup disappeared: %v", errUpstreamUnavailable, err)
		}
		if err != nil {
			return upstreamGroup{}, err
		}
		return upstreamGroup{path, info.Sys().(*syscall.Stat_t).Ino}, nil
	})
}

func selectUpstreamGroups(upstreams []outbound.LocalUpstream, readSockets func(bool) (string, error), identify func(string) (upstreamGroup, error)) ([]upstreamGroup, error) {
	var result []upstreamGroup
	for _, upstream := range upstreams {
		ready := false
		for _, endpoint := range upstream.Endpoints {
			paths, err := upstreamSocketGroups(readSockets, endpoint)
			if err != nil {
				return nil, fmt.Errorf("upstream %s: %w", endpoint, err)
			}
			if len(paths) == 0 {
				continue
			}
			if len(paths) != 1 {
				return nil, fmt.Errorf("%w: %s has ambiguous listening cgroups", errUpstreamUnavailable, endpoint)
			}
			group, err := identify(paths[0])
			if err != nil {
				return nil, fmt.Errorf("upstream %s: %w", endpoint, err)
			}
			ready = true
			if !slices.Contains(result, group) {
				result = append(result, group)
			}
		}
		if !ready {
			return nil, fmt.Errorf("%w: %s has no listening cgroup", errUpstreamUnavailable, upstream.Name)
		}
	}
	slices.SortFunc(result, func(a, b upstreamGroup) int { return strings.Compare(a.Path, b.Path) })
	return result, nil
}

func upstreamSocketGroups(readSockets func(bool) (string, error), endpoint netip.AddrPort) ([]string, error) {
	output, err := readSockets(endpoint.Addr().Is6())
	if err != nil {
		return nil, err
	}
	paths, err := parseSocketGroups(output, endpoint)
	if err != nil || len(paths) > 0 || !endpoint.Addr().Is4() {
		return paths, err
	}
	// A dual-stack wildcard may own the IPv4 socket as well.
	output, err = readSockets(true)
	if err != nil {
		return nil, err
	}
	return parseSocketGroups(output, endpoint)
}

func upstreamRules(groups []upstreamGroup) string {
	var rules strings.Builder
	for _, group := range groups {
		path := strings.TrimPrefix(group.Path, "/")
		fmt.Fprintf(&rules, "socket cgroupv2 level %d %s counter accept\n", strings.Count(path, "/")+1, strconv.Quote(path))
	}
	return rules.String()
}

func (t tools) updateUpstreamGroups(table string, groups []upstreamGroup) error {
	input := fmt.Sprintf("flush chain inet %s local_upstreams\n", table)
	for _, line := range strings.Split(strings.TrimSpace(upstreamRules(groups)), "\n") {
		if line != "" {
			input += fmt.Sprintf("add rule inet %s local_upstreams %s\n", table, line)
		}
	}
	_, err := command(t.nft, input, "-f", "-")
	return err
}
