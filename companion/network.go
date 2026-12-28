package companion

import (
	"net"
	"net/netip"
	"os"
	"os/user"
	"sort"
	"strings"
)

// NetworkSnapshot holds discovered local LAN, Tailscale, and global unicast IPv6 addresses.
type NetworkSnapshot struct {
	HostName    string
	Username    string
	LANHosts    []string
	LANIP       string
	TailscaleIP string
	IPv6Hosts   []string
}

// InterfaceAddr pairs a network adapter name with one of its assigned IP addresses.
type InterfaceAddr struct {
	Name string
	IP   netip.Addr
}

var virtualInterfaceSubstrings = []string{
	"vethernet",
	"wsl",
	"hyper-v",
	"docker",
	"vmware",
	"vmnet",
	"virtualbox",
	"vbox",
	"tailscale",
	"zerotier",
	"wintun",
	"wireguard",
	"tap-",
	"tun",
	"loopback",
	"npcap",
	"bluetooth",
	"hamachi",
	"radmin",
	"clash",
	"mihomo",
	"sing-box",
	"utun",
}

// IsVirtualInterfaceName reports whether a network adapter name identifies a virtual,
// tunnel, container, hypervisor, or proxy adapter rather than a physical LAN NIC.
func IsVirtualInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, sub := range virtualInterfaceSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// IsAPIPAIPv4 reports whether ip is a link-local APIPA IPv4 address (169.254.0.0/16).
func IsAPIPAIPv4(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 169 && b[1] == 254
}

func rfc1918PriorityTier(ipStr string) int {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return 3
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return 3
	}
	b := ip.As4()
	switch {
	case b[0] == 192 && b[1] == 168:
		return 0
	case b[0] == 10:
		return 1
	case b[0] == 172 && b[1] >= 16 && b[1] <= 31:
		return 2
	default:
		return 3
	}
}

// SelectNetworkAddrs classifies and prioritizes discovered interface addresses:
//   - APIPA (169.254.0.0/16) is excluded from LANHosts.
//   - Physical RFC 1918 IPv4 addresses are ranked ahead of virtual adapters, ordered by
//     192.168.x.x > 10.x.x.x > 172.16-31.x.x (then lexicographically within each tier).
//   - Virtual RFC 1918 IPv4 addresses are placed strictly after all physical addresses as fallback.
//   - Tailscale CGNAT (100.64.0.0/10) is returned separately in tailscaleIP.
//   - Global unicast IPv6 addresses (2000::/3 excluding 2001:db8::/32) are sorted and capped at 4.
func SelectNetworkAddrs(entries []InterfaceAddr) (lanHosts []string, tailscaleIP string, ipv6Hosts []string) {
	// lanVirtual maps IPv4 string -> true if only seen on virtual adapters; physical always wins.
	lanVirtual := make(map[string]bool)
	v6Set := make(map[string]struct{})
	var tsCandidates []string

	for _, ent := range entries {
		addr := ent.IP.Unmap()
		if !addr.IsValid() || addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		if addr.Is4() {
			if IsAPIPAIPv4(addr) || addr.IsLinkLocalUnicast() {
				continue
			}
			if IsTailscaleCGNAT(addr) {
				tsCandidates = append(tsCandidates, addr.String())
				continue
			}
			if addr.IsPrivate() {
				ipStr := addr.String()
				isVirt := IsVirtualInterfaceName(ent.Name)
				if prevVirt, seen := lanVirtual[ipStr]; !seen || (prevVirt && !isVirt) {
					lanVirtual[ipStr] = isVirt
				}
			}
		} else if IsGlobalUnicastIPv6(addr) {
			v6Set[addr.String()] = struct{}{}
		}
	}

	if len(tsCandidates) > 0 {
		sort.Strings(tsCandidates)
		tailscaleIP = tsCandidates[0]
	}

	for ip := range lanVirtual {
		lanHosts = append(lanHosts, ip)
	}
	sort.Slice(lanHosts, func(i, j int) bool {
		vi := lanVirtual[lanHosts[i]]
		vj := lanVirtual[lanHosts[j]]
		if vi != vj {
			return !vi // physical adapters strictly before virtual adapters
		}
		ti := rfc1918PriorityTier(lanHosts[i])
		tj := rfc1918PriorityTier(lanHosts[j])
		if ti != tj {
			return ti < tj // 192.168.x.x > 10.x.x.x > 172.16-31.x.x
		}
		return lanHosts[i] < lanHosts[j]
	})

	for ip := range v6Set {
		ipv6Hosts = append(ipv6Hosts, ip)
	}
	sort.Strings(ipv6Hosts)
	if len(ipv6Hosts) > 4 {
		ipv6Hosts = ipv6Hosts[:4]
	}
	return lanHosts, tailscaleIP, ipv6Hosts
}

// InspectNetwork scans local interfaces to discover LAN IPv4s, Tailscale 100.64/10, and global IPv6.
func InspectNetwork() NetworkSnapshot {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) == "" {
		host = "Windows PC"
	}
	username := os.Getenv("USERNAME")
	if username == "" {
		if u, err := user.Current(); err == nil {
			username = u.Username
			if idx := strings.LastIndex(username, `\`); idx >= 0 {
				username = username[idx+1:]
			}
		}
	}

	snap := NetworkSnapshot{
		HostName: host,
		Username: username,
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return snap
	}

	var entries []InterfaceAddr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			entries = append(entries, InterfaceAddr{
				Name: iface.Name,
				IP:   addr.Unmap(),
			})
		}
	}

	snap.LANHosts, snap.TailscaleIP, snap.IPv6Hosts = SelectNetworkAddrs(entries)
	if len(snap.LANHosts) > 0 {
		snap.LANIP = snap.LANHosts[0]
	}

	return snap
}
