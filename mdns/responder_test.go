package mdns

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestMDNSRecordContainsPlatformWindowsAndZeroSecrets(t *testing.T) {
	rec := TXTRecord{
		Version:        2,
		HostID:         "11111111-2222-4333-8444-555555555555",
		Name:           "Win11-Studio",
		CompanionPort:  5910,
		RFBPort:        5900,
		TailscaleIP:    "100.64.0.7",
		LANIP:          "192.168.1.42",
		PairingEnabled: true,
		Platform:       "windows",
	}
	m := rec.ToMap()
	if m["pl"] != "windows" || m["cp"] != "5910" || m["rp"] != "5900" || m["pair"] != "1" ||
		m["lan"] != "192.168.1.42" || m["lh"] != "win11-studio.local" {
		t.Fatalf("unexpected TXT map: %+v", m)
	}
	txt := rec.EncodeTXT()
	for _, want := range []string{"pl=windows", "lan=192.168.1.42", "lh=win11-studio.local"} {
		if !bytes.Contains(txt, []byte(want)) {
			t.Fatalf("TXT bytes missing %q: %q", want, string(txt))
		}
	}
	lower := strings.ToLower(string(txt))
	for _, forbidden := range []string{"password", "secret", "sharedkey", "rfbsecret"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("TXT leaked forbidden token %q", forbidden)
		}
	}

	// Verify empty LANIP omits lan= while still emitting sanitized lh=.
	noLAN := TXTRecord{
		Version:        2,
		HostID:         "11111111-2222-4333-8444-555555555555",
		Name:           "My Gaming PC!",
		CompanionPort:  5910,
		RFBPort:        5900,
		PairingEnabled: true,
		Platform:       "windows",
	}
	if _, exists := noLAN.ToMap()["lan"]; exists {
		t.Fatalf("expected lan key omitted when LANIP is empty")
	}
	noLANTXT := noLAN.EncodeTXT()
	if bytes.Contains(noLANTXT, []byte("lan=")) {
		t.Fatalf("TXT should omit lan= when empty: %q", string(noLANTXT))
	}
	if !bytes.Contains(noLANTXT, []byte("lh=my-gaming-pc.local")) {
		t.Fatalf("TXT missing sanitized lh=: %q", string(noLANTXT))
	}

	// Compatibility constant must remain untouched.
	if LegacyServiceType != "_keydeck._tcp.local." {
		t.Fatalf("LegacyServiceType changed: %q", LegacyServiceType)
	}

	resp := NewResponder(rec, []net.IP{net.ParseIP("192.168.1.42")})
	pkt := resp.BuildResponsePacket(120)
	if len(pkt) < 60 || !bytes.Contains(pkt, []byte("pl=windows")) ||
		!bytes.Contains(pkt, []byte("lan=192.168.1.42")) ||
		!bytes.Contains(pkt, []byte("lh=win11-studio.local")) ||
		!bytes.Contains(pkt, []byte("_mactap")) {
		t.Fatalf("invalid mDNS response packet len=%d", len(pkt))
	}
}
