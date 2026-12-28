package companion

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func TestIsVirtualInterfaceName(t *testing.T) {
	virtual := []string{
		"vEthernet (WSL (Hyper-V firewall))",
		"vEthernet (Default Switch)",
		"WSL",
		"Hyper-V Virtual Ethernet Adapter",
		"docker0",
		"VMware Network Adapter VMnet8",
		"vmnet1",
		"VirtualBox Host-Only Ethernet Adapter",
		"vboxnet0",
		"Tailscale",
		"ZeroTier One [abc123]",
		"Wintun Userspace Tunnel",
		"WireGuard Tunnel",
		"TAP-Windows Adapter V9",
		"tun0",
		"Loopback Pseudo-Interface 1",
		"Npcap Loopback Adapter",
		"Bluetooth Network Connection",
		"Hamachi",
		"Radmin VPN",
		"Clash",
		"Mihomo",
		"sing-box tun",
		"utun3",
	}
	for _, name := range virtual {
		if !IsVirtualInterfaceName(name) {
			t.Errorf("IsVirtualInterfaceName(%q) = false, want true", name)
		}
	}

	physical := []string{
		"Wi-Fi",
		"Ethernet",
		"Ethernet 2",
		"WLAN",
		"en0",
		"eth0",
		"本地连接",
		"以太网",
	}
	for _, name := range physical {
		if IsVirtualInterfaceName(name) {
			t.Errorf("IsVirtualInterfaceName(%q) = true, want false", name)
		}
	}
}

func TestSelectNetworkAddrsPhysicalPriorityVirtualFallbackAndAPIPA(t *testing.T) {
	mustIP := func(s string) netip.Addr { return netip.MustParseAddr(s) }

	// 1. WSL2 / Hyper-V / Docker 172.x & 10.x virtual adapters MUST sort strictly AFTER physical Wi-Fi 192.168.x.x.
	entries := []InterfaceAddr{
		{Name: "vEthernet (WSL)", IP: mustIP("172.24.160.1")},
		{Name: "vEthernet (Default Switch)", IP: mustIP("172.17.0.1")},
		{Name: "DockerNAT", IP: mustIP("10.0.75.1")},
		{Name: "VMware Network Adapter VMnet8", IP: mustIP("192.168.152.1")},
		{Name: "Ethernet", IP: mustIP("169.254.42.99")}, // APIPA must be excluded
		{Name: "Ethernet 2", IP: mustIP("172.16.20.10")},
		{Name: "Ethernet", IP: mustIP("10.10.0.5")},
		{Name: "Wi-Fi", IP: mustIP("192.168.31.120")},
		{Name: "Wi-Fi 2", IP: mustIP("192.168.1.50")},
		{Name: "Tailscale", IP: mustIP("100.64.0.42")},
	}
	lanHosts, tsIP, _ := SelectNetworkAddrs(entries)
	wantLAN := []string{
		// Physical: 192.168.x.x > 10.x.x.x > 172.16-31.x.x (lexicographic within tier)
		"192.168.1.50",
		"192.168.31.120",
		"10.10.0.5",
		"172.16.20.10",
		// Virtual strictly after physical (same tier order as fallback)
		"192.168.152.1",
		"10.0.75.1",
		"172.17.0.1",
		"172.24.160.1",
	}
	if !reflect.DeepEqual(lanHosts, wantLAN) {
		t.Fatalf("LANHosts order mismatch:\ngot:  %v\nwant: %v", lanHosts, wantLAN)
	}
	if tsIP != "100.64.0.42" {
		t.Fatalf("TailscaleIP = %q, want 100.64.0.42", tsIP)
	}

	// 2. Virtual-only fallback when no physical NIC has an RFC 1918 address.
	virtOnly := []InterfaceAddr{
		{Name: "vEthernet (WSL)", IP: mustIP("172.24.160.1")},
		{Name: "DockerNAT", IP: mustIP("10.0.75.1")},
		{Name: "Wi-Fi", IP: mustIP("169.254.10.20")}, // APIPA excluded
	}
	lanVirt, _, _ := SelectNetworkAddrs(virtOnly)
	wantVirt := []string{"10.0.75.1", "172.24.160.1"}
	if !reflect.DeepEqual(lanVirt, wantVirt) {
		t.Fatalf("virtual-only fallback mismatch:\ngot:  %v\nwant: %v", lanVirt, wantVirt)
	}

	// 3. APIPA-only returns empty LANHosts.
	apipaOnly := []InterfaceAddr{
		{Name: "Ethernet", IP: mustIP("169.254.1.2")},
		{Name: "Wi-Fi", IP: mustIP("169.254.254.254")},
	}
	lanAPIPA, _, _ := SelectNetworkAddrs(apipaOnly)
	if len(lanAPIPA) != 0 {
		t.Fatalf("expected APIPA addresses to be excluded, got %v", lanAPIPA)
	}
}

func TestCompanion5910StillRejectsGlobalUnicastIPv6(t *testing.T) {
	// Companion :5910 MUST remain strictly closed to global unicast IPv6 (2000::/3) and public IPv4.
	for _, ip := range []string{"2001:db8::1", "2606:4700::1", "198.51.100.1", "8.8.8.8"} {
		addr := &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321}
		if IsAllowedPeerAddr(addr) {
			t.Fatalf("Companion :5910 IsAllowedPeerAddr(%s) = true, want false (MUST stay closed to public IPs / 2000::/3)", ip)
		}
	}
	// Companion :5910 continues allowing private/LAN/Tailscale/ULA/Link-Local/Loopback.
	for _, ip := range []string{"127.0.0.1", "::1", "192.168.1.50", "10.0.0.2", "172.16.0.9", "100.64.0.7", "fd00::1", "fe80::1"} {
		addr := &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321}
		if !IsAllowedPeerAddr(addr) {
			t.Fatalf("Companion :5910 IsAllowedPeerAddr(%s) = false, want true", ip)
		}
	}
}
