package core

import "net/netip"

// EnumerateLocalLANIPv4 discovers active physical RFC1918 LAN IPv4 addresses and prefixes
// using Go's OS-agnostic net.Interfaces standard-library API.
func EnumerateLocalLANIPv4() ([]netip.Addr, []netip.Prefix) {
	return enumerateLocalLANIPv4Stdlib()
}
