package pairing

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMTP2HandshakeGraceSingleUseAndCooldown(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	codes := []string{"123456", "654321", "111222", "333444"}
	codeIdx := 0
	mgr := NewManager(
		WithNowFunc(func() time.Time { return now }),
		WithCodeGenFunc(func() string {
			c := codes[codeIdx%len(codes)]
			codeIdx++
			return c
		}),
	)

	sharedKey := make([]byte, 32)
	_, _ = rand.Read(sharedKey)
	bundleProvider := func() PairingBundle {
		return PairingBundle{
			V:             ProtocolVersionV2,
			Platform:      PlatformWindows,
			HostID:        "11111111-2222-4333-8444-555555555555",
			HostName:      "Win11-Dev",
			SharedKey:     base64.StdEncoding.EncodeToString(sharedKey),
			LANHosts:      []string{"192.168.1.42"},
			TailscaleIP:   "100.64.0.9",
			RelayURL:      "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/",
			CompanionPort: 5910,
			RFBPort:       5900,
			RFBSecret:     "Ab34Xy89",
			MacUser:       "alex",
		}
	}

	// Verify active code & slot hash format (43 chars Base64URL)
	snap := mgr.CurrentSnapshot()
	if snap.Code != "123456" || snap.FormattedCode() != "123 456" {
		t.Fatalf("unexpected initial code: %+v", snap)
	}
	slots := mgr.CurrentSlotHashes()
	if len(slots.PairSlotHash) != 43 || slots.PrevPairSlotHash != "" {
		t.Fatalf("unexpected slot hashes: %+v", slots)
	}

	// Advance 65s -> code rotates to "654321", "123456" enters 10s grace window!
	now = now.Add(65 * time.Second)
	mgr.Tick(false)
	slots = mgr.CurrentSlotHashes()
	if slots.PairSlotHash != PairSlotHash("654321") || slots.PrevPairSlotHash != PairSlotHash("123456") {
		t.Fatalf("grace window slot hashes mismatch: %+v", slots)
	}

	// Pair using the grace-window code "123456"
	ch, err := NewClientHandshake("123456", "iphone-1", "iPhone 16 Pro")
	if err != nil {
		t.Fatalf("NewClientHandshake: %v", err)
	}
	frame, err := EncodeMTP2Frame(ch.Request)
	if err != nil {
		t.Fatalf("EncodeMTP2Frame: %v", err)
	}
	var decodedReq PairingCodeRequest
	if err := DecodeMTP2Frame(frame, &decodedReq); err != nil {
		t.Fatalf("DecodeMTP2Frame: %v", err)
	}
	resp := mgr.HandlePairingRequest(decodedReq, bundleProvider)
	if !resp.OK || resp.Status != "paired" {
		t.Fatalf("expected paired via grace code, got %+v", resp)
	}

	bundle, err := ch.VerifyAndUnseal(resp)
	if err != nil {
		t.Fatalf("VerifyAndUnseal: %v", err)
	}
	if bundle.Platform != "windows" || bundle.RFBSecret != "Ab34Xy89" || bundle.RFBPort != 5900 {
		t.Fatalf("pinned contract fields mismatch: %+v", bundle)
	}
	rawJSON, _ := json.Marshal(bundle)
	if !strings.Contains(string(rawJSON), `"platform":"windows"`) || !strings.Contains(string(rawJSON), `"rfbSecret":"Ab34Xy89"`) {
		t.Fatalf("expected JSON keys platform & rfbSecret, got %s", rawJSON)
	}

	// Single-use invariant: replaying "123456" or "654321" must FAIL
	chReplay, _ := NewClientHandshake("123456", "iphone-2", "Attacker")
	respReplay := mgr.HandlePairingRequest(chReplay.Request, bundleProvider)
	if respReplay.OK || respReplay.Status != "invalid_code" {
		t.Fatalf("replayed code must fail, got %+v", respReplay)
	}

	// 4 more wrong attempts -> 5th triggers 60s rate_limited cooldown
	for i := 0; i < 4; i++ {
		bad, _ := NewClientHandshake("999999", "iphone-bad", "Brute")
		r := mgr.HandlePairingRequest(bad.Request, bundleProvider)
		if i < 3 {
			if r.Status != "invalid_code" {
				t.Fatalf("attempt %d expected invalid_code, got %+v", i+2, r)
			}
		} else {
			if r.Status != "rate_limited" || r.RetryAfterSeconds == nil || *r.RetryAfterSeconds != 60 {
				t.Fatalf("5th failure must trigger 60s rate_limited, got %+v", r)
			}
		}
	}

	// Even with the valid rotated code, blocked during cooldown
	validCode := mgr.CurrentSnapshot().Code
	chDuringLock, _ := NewClientHandshake(validCode, "iphone-good", "iPhone")
	rLock := mgr.HandlePairingRequest(chDuringLock.Request, bundleProvider)
	if rLock.OK || rLock.Status != "rate_limited" {
		t.Fatalf("expected rate_limited during cooldown, got %+v", rLock)
	}

	// After 61s cooldown clears
	now = now.Add(61 * time.Second)
	mgr.Tick(false)
	freshCode := mgr.CurrentSnapshot().Code
	chAfter, _ := NewClientHandshake(freshCode, "iphone-good", "iPhone")
	rAfter := mgr.HandlePairingRequest(chAfter.Request, bundleProvider)
	if !rAfter.OK || rAfter.Status != "paired" {
		t.Fatalf("expected pairing to succeed after cooldown, got %+v", rAfter)
	}
}

func TestPairingURIAndQRCode(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	uri, err := URIPayload{
		HostID:        "11111111-2222-4333-8444-555555555555",
		Name:          "Office PC",
		LANHosts:      []string{"192.168.1.50"},
		TailscaleIP:   "100.64.1.2",
		IPv6Hosts:     []string{"2001:db8::1"},
		RelayURL:      "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/",
		CompanionPort: 5910,
		RFBPort:       5900,
		SharedKey:     key,
		Username:      "alice",
		Platform:      PlatformWindows,
	}.BuildURI()
	if err != nil {
		t.Fatalf("BuildURI: %v", err)
	}
	if !strings.Contains(uri, "&pl=windows") {
		t.Fatalf("QR URI missing &pl=windows: %s", uri)
	}
	if strings.Contains(strings.ToLower(uri), "secret") || strings.Contains(strings.ToLower(uri), "password") {
		t.Fatalf("QR URI must never carry secret/password: %s", uri)
	}

	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if parsed.Platform != "windows" || !bytes.Equal(parsed.SharedKey, key) || parsed.RFBPort != 5900 {
		t.Fatalf("parsed URI mismatch: %+v", parsed)
	}

	// Forbidden param rejection
	if _, err := ParseURI(uri + "&rfbSecret=Ab34Xy89"); err == nil {
		t.Fatalf("expected ParseURI to reject rfbSecret query parameter")
	}

	// Clean-room QR encoder test across long URI
	qr, err := EncodeQR([]byte(uri))
	if err != nil {
		t.Fatalf("EncodeQR: %v", err)
	}
	if qr.Version < 7 || qr.Size != 17+4*qr.Version {
		t.Fatalf("unexpected QR geometry: v=%d size=%d", qr.Version, qr.Size)
	}
	// Verify top-left finder pattern 7x7 dark border + center
	if !qr.Modules[0][0] || !qr.Modules[3][3] || qr.Modules[1][1] {
		t.Fatalf("invalid finder pattern")
	}
	px, w, h := qr.ToBGRA32(4, 2)
	if len(px) != w*h*4 || w != (qr.Size+4)*4 {
		t.Fatalf("unexpected BGRA32 buffer size")
	}
}
