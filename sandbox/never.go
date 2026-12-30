package sandbox

import (
	"fmt"
	"net/netip"
	"strings"
)

var builtinNeverPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

// BuildNeverList returns every builtin never-listed range plus configured extras.
func BuildNeverList(extra []string) ([]netip.Prefix, error) {
	extraPrefixes, err := parseNeverPrefixes(extra)
	if err != nil {
		return nil, err
	}
	list := make([]netip.Prefix, 0, len(builtinNeverPrefixes)+len(extraPrefixes))
	list = append(list, builtinNeverPrefixes...)
	list = append(list, extraPrefixes...)
	return list, nil
}

func parseNeverPrefixes(entries []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		prefix, err := parseNetworkPrefix(entry)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// IsNeverAddress always denies builtin never ranges, configured extras, and
// NAT64 embedded forms of those ranges or default-denied private IPv4 space.
func IsNeverAddress(address netip.Addr, extraNever []netip.Prefix) bool {
	if !address.IsValid() {
		return true
	}
	address = address.Unmap()
	for _, prefix := range builtinNeverPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	for _, prefix := range extraNever {
		if prefix.Contains(address) {
			return true
		}
	}
	if address.Is6() && nat64Prefix.Contains(address) {
		embedded := embeddedNAT64IPv4(address)
		if !embedded.IsValid() || isPrivateAddress(embedded) {
			return true
		}
		for _, prefix := range builtinNeverPrefixes {
			if prefix.Contains(embedded) {
				return true
			}
		}
		for _, prefix := range extraNever {
			if prefix.Contains(embedded) {
				return true
			}
		}
	}
	return false
}

func isPrivateAddress(address netip.Addr) bool {
	address = address.Unmap()
	for _, prefix := range privatePrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func embeddedNAT64IPv4(address netip.Addr) netip.Addr {
	bytes := address.As16()
	return netip.AddrFrom4([4]byte{bytes[12], bytes[13], bytes[14], bytes[15]})
}

func parseNetworkPrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, fmt.Errorf("empty network entry")
	}
	if strings.Contains(value, "%") {
		return netip.Prefix{}, fmt.Errorf("IPv6 zone is not allowed in %q", value)
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped prefix %q", value)
			}
			return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked(), nil
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid network entry %q", value)
	}
	if address.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("IPv6 zone is not allowed in %q", value)
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// SplitCIDRList splits comma, newline or whitespace separated CIDRs from config.
func SplitCIDRList(raw string) []string {
	return strings.FieldsFunc(raw, func(character rune) bool {
		switch character {
		case ',', ' ', '\t', '\r', '\n':
			return true
		default:
			return false
		}
	})
}
