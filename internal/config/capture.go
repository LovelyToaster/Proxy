package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

func ValidateCapture(c Capture) error {
	if c.Mode == "off" {
		if c.DNSHijack {
			return errors.New("DNS hijack requires an active capture mode")
		}
		return nil
	}
	if c.Mode == "windivert" {
		hostScope := c.Scope == "global" || c.Scope == "gateway"
		if !hostScope && !windowsAppPath.MatchString(c.WindowsApplication) {
			return errors.New("WinDivert requires an absolute windows_application .exe path")
		}
		if c.Scope == "application" || hostScope {
			if hostScope && c.WindowsApplication != "" {
				return errors.New("global/gateway capture must omit windows_application")
			}
			if len(c.ExcludeApplications) > 64 {
				return errors.New("too many excluded applications")
			}
			for _, app := range c.ExcludeApplications {
				if !windowsAppPath.MatchString(app) {
					return errors.New("excluded applications require absolute .exe paths")
				}
			}
			if c.Scope != "gateway" && len(c.Interfaces) != 0 {
				return errors.New("capture.interfaces is only supported for gateway scope on Windows")
			}
			if len(c.Interfaces) > 8 {
				return errors.New("too many capture interfaces")
			}
			for _, name := range c.Interfaces {
				trimmed := strings.TrimSpace(name)
				if trimmed == "" || trimmed != name || strings.EqualFold(trimmed, "lo") || strings.ContainsAny(name, "\x00\r\n") || len(name) > 128 {
					return errors.New("invalid Windows capture interface")
				}
			}
			if c.Namespace != "" || !c.IPv4 && !c.IPv6 || c.Port < 1024 || len(c.CIDRs) > 128 || len(c.Ports) > 64 {
				return errors.New("invalid WinDivert capture scope")
			}
			for _, prefix := range c.CIDRs {
				if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() ||
					prefix.Addr().Is4() && !c.IPv4 || prefix.Addr().Is6() && !c.IPv6 {
					return errors.New("invalid WinDivert target prefix")
				}
			}
			for _, port := range c.Ports {
				if port == 0 || port == c.Port || port == 53 {
					return errors.New("invalid WinDivert target port; DNS 53 uses dns.hijack")
				}
			}
			return nil
		}
		if c.Scope != "" && c.Scope != "lab" {
			return errors.New("WinDivert scope must be lab, application, global or gateway")
		}
		if err := validateWinDivertLab(c); err != nil {
			return fmt.Errorf("WinDivert scope: %w", err)
		}
		for _, prefix := range c.CIDRs {
			if !prefix.Addr().IsLoopback() {
				return errors.New("WinDivert prototype requires loopback targets")
			}
		}
		return nil
	}
	if c.Mode != "local" && c.Mode != "gateway" {
		return errors.New("capture.mode must be off, local, gateway or windivert")
	}
	hostScope := c.Scope == "global" || c.Scope == "gateway"
	if c.Scope != "" && c.Scope != "lab" && !hostScope {
		return errors.New("Linux capture.scope must be lab, global or gateway")
	}
	if c.Scope == "gateway" && c.Mode != "gateway" {
		return errors.New("capture.scope: gateway requires gateway mode")
	}
	if c.WindowsApplication != "" || len(c.ExcludeApplications) != 0 {
		return errors.New("Linux capture does not support Windows application selectors")
	}
	if (!hostScope || c.Namespace != "") && !namespaceID.MatchString(c.Namespace) {
		return errors.New("capture.namespace must identify the isolated Linux network namespace")
	}
	if !c.IPv4 && !c.IPv6 || c.Port < 1024 || !hostScope && (len(c.CIDRs) == 0 || len(c.Ports) == 0 && !c.DNSHijack) {
		return errors.New("capture requires an address family, listener port, target CIDRs and target ports")
	}
	if c.Mode == "local" && len(c.Interfaces) > 0 {
		return errors.New("capture.interfaces is required for gateway mode only")
	}
	if c.Mode == "gateway" && c.Scope != "gateway" && len(c.Interfaces) == 0 {
		return errors.New("capture.interfaces is required for gateway mode only")
	}
	if len(c.CIDRs) > 128 || len(c.Ports) > 64 || len(c.Interfaces) > 8 ||
		len(c.CIDRs)*len(c.Ports)*max(1, len(c.Interfaces)) > 4096 {
		return errors.New("capture scope would generate too many rules")
	}
	for _, name := range c.Interfaces {
		if name == "lo" || !interfaceName.MatchString(name) {
			return errors.New("invalid capture interface")
		}
	}
	for _, prefix := range c.CIDRs {
		if !prefix.IsValid() || !hostScope && prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() ||
			prefix.Addr().Is4() && !c.IPv4 || prefix.Addr().Is6() && !c.IPv6 {
			return fmt.Errorf("invalid or disabled-family capture prefix %s", prefix)
		}
	}
	for _, port := range c.Ports {
		if port == 0 || port == c.Port || !hostScope && port == 22 || port == 53 {
			return fmt.Errorf("port %d is excluded from ordinary capture; use dns.hijack for DNS 53", port)
		}
	}
	return nil
}

func validateWinDivertLab(c Capture) error {
	if !windowsAppPath.MatchString(c.WindowsApplication) || c.Namespace != "" || len(c.Interfaces) != 0 {
		return errors.New("lab scope requires an absolute local .exe path")
	}
	if !c.IPv4 && !c.IPv6 || c.Port < 1024 || len(c.Ports) > 1 ||
		len(c.Ports) == 0 && (!c.DNSHijack || c.UDP) ||
		len(c.Ports) == 1 && (c.Ports[0] < 1024 || c.Ports[0] == c.Port) {
		return errors.New("lab scope requires one high target port distinct from the listener port, or DNS-only capture")
	}
	v4, v6 := false, false
	for _, prefix := range c.CIDRs {
		ip := prefix.Addr()
		if !ip.IsValid() || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
			ip == netip.MustParseAddr("255.255.255.255") || prefix.Bits() != ip.BitLen() {
			return errors.New("lab scope requires exact, unicast target addresses")
		}
		if (c.UDP || c.DNSHijack) && !ip.IsLoopback() {
			return errors.New("lab scope UDP and DNS capture require loopback targets")
		}
		if ip.Is4() {
			if v4 {
				return errors.New("lab scope accepts one target per address family")
			}
			v4 = true
		} else {
			if v6 {
				return errors.New("lab scope accepts one target per address family")
			}
			v6 = true
		}
	}
	if v4 != c.IPv4 || v6 != c.IPv6 {
		return errors.New("lab scope requires exactly one target for each enabled address family")
	}
	return nil
}
