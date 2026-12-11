package runtimehttp

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

var blockedCIDRs = mustParseCIDRs([]string{
	"0.0.0.0/8",       // Unspecified / current network
	"10.0.0.0/8",      // RFC1918 private
	"100.64.0.0/10",   // CGNAT / shared address space
	"127.0.0.0/8",     // IPv4 loopback
	"169.254.0.0/16",  // Link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",   // RFC1918 private
	"192.168.0.0/16",  // RFC1918 private
	"::/128",          // IPv6 unspecified
	"::1/128",         // IPv6 loopback
	"fc00::/7",        // IPv6 Unique Local Address (ULA)
	"fe80::/10",       // IPv6 link-local
})

var blockedMetadataHosts = map[string]bool{
	"localhost":                true,
	"metadata.google.internal": true,
	"metadata":                 true,
	"instance-data":            true,
}

func mustParseCIDRs(raw []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			panic("invalid CIDR: " + s)
		}
		out = append(out, ipNet)
	}
	return out
}

// IsBlockedIP returns true if ip belongs to loopback, private RFC1918, CGNAT,
// link-local/cloud-metadata, multicast, unspecified, or IPv6 ULA ranges.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, cidr := range blockedCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateOutboundURL enforces defensive SSRF egress rules on a candidate server-side fetch URL.
// It rejects non-HTTP(S) schemes, known cloud metadata hostnames, literal private/loopback/metadata IPs,
// and hostnames not present in an optional allowlist.
func ValidateOutboundURL(rawURL string, allowHosts []string) error {
	if strings.TrimSpace(rawURL) == "" {
		return fmt.Errorf("outbound URL cannot be empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid outbound URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("blocked URL scheme %q (only http/https permitted)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("blocked URL containing embedded credentials")
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("outbound URL missing hostname")
	}
	if blockedMetadataHosts[host] {
		return fmt.Errorf("blocked sensitive/metadata hostname %q", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedIP(ip) {
			return fmt.Errorf("blocked private, loopback, or metadata IP %q", host)
		}
	}

	if len(allowHosts) > 0 {
		matched := false
		for _, allowed := range allowHosts {
			if strings.EqualFold(strings.TrimSpace(allowed), host) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("hostname %q is not in outbound allowlist", host)
		}
	}

	return nil
}
