package relay

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mactap-windows/capture"
	"mactap-windows/companion"
	"mactap-windows/input"
	"mactap-windows/pairing"
	"mactap-windows/rfb"
	"mactap-windows/storage"
)

func TestMT3ECryptoAndLayer2PrefixGate(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	clientHS, err := NewClientHandshake(key)
	if err != nil {
		t.Fatalf("NewClientHandshake: %v", err)
	}
	if len(clientHS.ClientHello) != 84 {
		t.Fatalf("expected 84B ClientHello, got %d", len(clientHS.ClientHello))
	}
	serverHello, hostCipher, err := AcceptHandshake(clientHS.ClientHello, key)
	if err != nil {
		t.Fatalf("AcceptHandshake: %v", err)
	}
	if len(serverHello) != 84 {
		t.Fatalf("expected 84B ServerHello, got %d", len(serverHello))
	}
	clientCipher, err := clientHS.Complete(serverHello)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// Bidirectional encrypted frames + strict monotonic sequence check
	msg1 := []byte("hello-windows-rfb-stream")
	sealed1, err := clientCipher.Seal(msg1)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(sealed1) != 8+len(msg1)+16 {
		t.Fatalf("unexpected MT3E wire length %d", len(sealed1))
	}
	opened1, err := hostCipher.Open(sealed1)
	if err != nil || !bytes.Equal(opened1, msg1) {
		t.Fatalf("Open mismatch: %q err=%v", opened1, err)
	}
	// Replaying seq=0 must fail
	if _, err := hostCipher.Open(sealed1); err == nil {
		t.Fatalf("expected replay of seq=0 to fail")
	}

	// Layer 2 CompanionTunnelPrefixGate: intact MTF1 and 1-byte trickled M-T-F-1
	var g1 CompanionTunnelPrefixGate
	if fwd, blocked := g1.Ingest([]byte("MTF1xxxx")); !blocked || len(fwd) != 0 {
		t.Fatalf("expected intact MTF1 to be blocked")
	}
	var g2 CompanionTunnelPrefixGate
	for i, ch := range []byte{'M', 'T', 'F', '1'} {
		fwd, blocked := g2.Ingest([]byte{ch})
		if i < 3 && (blocked || len(fwd) != 0) {
			t.Fatalf("step %d should be pending", i)
		}
		if i == 3 && !blocked {
			t.Fatalf("trickled M-T-F-1 must be blocked on 4th byte")
		}
	}
	var g3 CompanionTunnelPrefixGate
	fwd, blocked := g3.Ingest([]byte{0x00, 0x00, 0x00, 0x40, 0xAB})
	if blocked || len(fwd) != 5 {
		t.Fatalf("normal control frame should pass gate")
	}
}

func TestHostClientDefaultURLAndSetBaseURLReconnect(t *testing.T) {
	if DefaultRelayBaseURL != "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/" {
		t.Fatalf("DefaultRelayBaseURL = %q, want unified Cloudflare default", DefaultRelayBaseURL)
	}

	var hitsA, hitsB atomic.Int32
	var seenQueryA, seenQueryB atomic.Value
	var seenRegA, seenRegB atomic.Value
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	makeMockRelay := func(counter *atomic.Int32, seenQuery, seenReg *atomic.Value) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenQuery.Store(r.URL.Query().Get("hostId"))
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			var reg hostOutboundMsg
			if err := c.ReadJSON(&reg); err != nil || reg.Type != "host.register" {
				return
			}
			seenReg.Store(reg.HostID)
			counter.Add(1)
			_ = c.WriteJSON(relayEnvelope{Type: "host.registered", OK: true, TTLSec: 75})
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}
		}))
	}

	srvA := makeMockRelay(&hitsA, &seenQueryA, &seenRegA)
	defer srvA.Close()
	srvB := makeMockRelay(&hitsB, &seenQueryB, &seenRegB)
	defer srvB.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	// Intentionally pass lowercase UUID with surrounding whitespace to verify uppercase normalization.
	rawHostID := "  a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d  "
	wantHostID := "A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D"
	hc := NewHostClient(HostClientConfig{
		BaseURL:          srvA.URL + "/",
		HostID:           rawHostID,
		SharedKey:        key,
		CompanionVersion: companion.CompanionVersion,
	})
	hc.Start()
	defer hc.Stop()

	deadline := time.Now().Add(4 * time.Second)
	for hitsA.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("HostClient never registered on initial relay A")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, _ := seenQueryA.Load().(string); got != wantHostID {
		t.Fatalf("/ws/host ?hostId= not uppercased on relay A: got %q, want %q", got, wantHostID)
	}
	if got, _ := seenRegA.Load().(string); got != wantHostID {
		t.Fatalf("host.register hostId not uppercased on relay A: got %q, want %q", got, wantHostID)
	}

	// Switch custom relay URL dynamically at runtime -> must reconnect to relay B cleanly.
	hc.SetBaseURL(srvB.URL + "/")
	if got := hc.BaseURL(); got != srvB.URL+"/" {
		t.Fatalf("BaseURL() = %q, want %q", got, srvB.URL+"/")
	}
	deadline = time.Now().Add(5 * time.Second)
	for hitsB.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("HostClient did not reconnect to updated relay B")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got, _ := seenQueryB.Load().(string); got != wantHostID {
		t.Fatalf("/ws/host ?hostId= not uppercased on relay B: got %q, want %q", got, wantHostID)
	}
	if got, _ := seenRegB.Load().(string); got != wantHostID {
		t.Fatalf("host.register hostId not uppercased on relay B: got %q, want %q", got, wantHostID)
	}
}

func TestHostClientInstantSetBaseURLDuringBlockedDialAndBackoff(t *testing.T) {
	var hitsGood atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	goodRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		var reg hostOutboundMsg
		if err := c.ReadJSON(&reg); err != nil || reg.Type != "host.register" {
			return
		}
		hitsGood.Add(1)
		_ = c.WriteJSON(relayEnvelope{Type: "host.registered", OK: true, TTLSec: 75})
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer goodRelay.Close()

	// Part 1: Blocked in-flight TCP dial (accepts connection, never sends HTTP response).
	stalledLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stalled: %v", err)
	}
	defer stalledLn.Close()
	acceptedCh := make(chan struct{}, 1)
	go func() {
		conn, err := stalledLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		select {
		case acceptedCh <- struct{}{}:
		default:
		}
		_, _ = io.Copy(io.Discard, conn)
	}()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	hc1 := NewHostClient(HostClientConfig{
		BaseURL:          "http://" + stalledLn.Addr().String() + "/",
		HostID:           "11111111-2222-3333-4444-555555555555",
		SharedKey:        key,
		CompanionVersion: companion.CompanionVersion,
		Logf:             func(string, ...any) {},
	})
	hc1.Start()
	defer hc1.Stop()

	select {
	case <-acceptedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("stalled listener never received dial attempt")
	}

	switchStart := time.Now()
	hc1.SetBaseURL(goodRelay.URL + "/")
	deadline := time.Now().Add(1 * time.Second)
	for hitsGood.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("SetBaseURL during blocked dial did not connect within 1s (elapsed=%v)", time.Since(switchStart))
		}
		time.Sleep(10 * time.Millisecond)
	}
	hc1.Stop()

	// Part 2: Backoff sleep (HTTP 503 forces immediate dial failure -> >= 2s backoff after 2nd attempt).
	var failHits atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failHits.Add(1)
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	hc2 := NewHostClient(HostClientConfig{
		BaseURL:          failSrv.URL + "/",
		HostID:           "11111111-2222-3333-4444-555555555555",
		SharedKey:        key,
		CompanionVersion: companion.CompanionVersion,
		Logf:             func(string, ...any) {},
	})
	hc2.Start()
	defer hc2.Stop()

	deadline = time.Now().Add(4 * time.Second)
	for failHits.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("expected >= 2 fast 503 attempts before backoff check, got %d", failHits.Load())
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Allow runLoop to enter the 2s backoff sleep timer.
	time.Sleep(100 * time.Millisecond)

	before := hitsGood.Load()
	switchStart = time.Now()
	hc2.SetBaseURL(goodRelay.URL + "/")
	deadline = time.Now().Add(1 * time.Second)
	for hitsGood.Load() <= before {
		if time.Now().After(deadline) {
			t.Fatalf("SetBaseURL during backoff sleep did not connect within 1s (elapsed=%v)", time.Since(switchStart))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHostClientDialErrorLoggingRedactedAndRateLimited(t *testing.T) {
	redacted := RedactURLForLog("wss://user:pass@relay.example.com/ws/host?auth=SECRET_AUTH&token=SECRET_TOK&hostId=ABC#frag")
	if redacted != "wss://relay.example.com/ws/host" {
		t.Fatalf("RedactURLForLog = %q, want wss://relay.example.com/ws/host", redacted)
	}
	sanErr := sanitizeDialError(errors.New("dial failed for wss://u:p@relay.example.com/ws/tunnel?auth=SECRET_AUTH&token=SECRET_TOK&role=host secret=TOP_SECRET"))
	for _, leak := range []string{"SECRET_AUTH", "SECRET_TOK", "TOP_SECRET", "u:p@"} {
		if strings.Contains(sanErr, leak) {
			t.Fatalf("sanitizeDialError leaked %q in %q", leak, sanErr)
		}
	}
	if !strings.Contains(sanErr, "wss://relay.example.com/ws/tunnel") {
		t.Fatalf("sanitizeDialError dropped safe endpoint in %q", sanErr)
	}

	var logMu sync.Mutex
	var logs []string
	var hits atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "blocked", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	hc := NewHostClient(HostClientConfig{
		BaseURL:         failSrv.URL + "/?auth=NEVER_LOG_ME&token=NO_TOKEN",
		HostID:          "11111111-2222-3333-4444-555555555555",
		SharedKey:       key,
		DialLogInterval: 5 * time.Second,
		Logf: func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		},
	})
	hc.Start()
	defer hc.Stop()

	// Wait for >= 2 dial failures so rate-limiting suppresses the 2nd log line.
	deadline := time.Now().Add(4 * time.Second)
	for hits.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("expected >= 2 failed dial attempts, got %d", hits.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	logMu.Lock()
	if len(logs) != 1 {
		got := append([]string(nil), logs...)
		logMu.Unlock()
		t.Fatalf("expected rate-limited dial log count = 1, got %d: %v", len(got), got)
	}
	firstLog := logs[0]
	logMu.Unlock()
	for _, leak := range []string{"NEVER_LOG_ME", "NO_TOKEN", "hostId="} {
		if strings.Contains(firstLog, leak) {
			t.Fatalf("dial log leaked %q: %q", leak, firstLog)
		}
	}
	if !strings.Contains(firstLog, "dial failed kind=control") {
		t.Fatalf("unexpected dial log message: %q", firstLog)
	}

	// Verify per-(kind, safeURL) suppression isolation: tunnel failure on identical safeURL logs immediately
	// without being suppressed by control, while repeat tunnel/control failures are suppressed independently.
	wsBase := strings.Replace(failSrv.URL, "http://", "ws://", 1)
	hc.logDialError("tunnel", wsBase+"/ws/host?auth=NO_TUN_AUTH", errors.New("tunnel dial failed"))
	hc.logDialError("tunnel", wsBase+"/ws/host?auth=NO_TUN_AUTH", errors.New("tunnel dial failed"))
	hc.logDialError("control", wsBase+"/ws/host?hostId=X", errors.New("control dial failed"))
	hc.logDialError("tunnel", wsBase+"/ws/host?auth=NO_TUN_AUTH", errors.New("tunnel dial failed"))
	logMu.Lock()
	defer logMu.Unlock()
	if len(logs) != 2 {
		t.Fatalf("expected 2 distinct (kind, safeURL) dial logs, got %d: %v", len(logs), logs)
	}
	if !strings.Contains(logs[1], "kind=tunnel") || strings.Contains(logs[1], "NO_TUN_AUTH") {
		t.Fatalf("unexpected tunnel dial log: %q", logs[1])
	}
}

func TestHostClientDialAttemptContextStalledProxyCancel(t *testing.T) {
	stalledProxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stalled proxy: %v", err)
	}
	defer stalledProxy.Close()

	acceptedCh := make(chan struct{}, 1)
	proxyClosedCh := make(chan struct{}, 1)
	go func() {
		conn, err := stalledProxy.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		select {
		case acceptedCh <- struct{}{}:
		default:
		}
		_, _ = io.Copy(io.Discard, conn)
		select {
		case proxyClosedCh <- struct{}{}:
		default:
		}
	}()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	hc := NewHostClient(HostClientConfig{
		BaseURL:   DefaultRelayBaseURL,
		HostID:    "11111111-2222-3333-4444-555555555555",
		SharedKey: key,
		Logf:      func(string, ...any) {},
	})
	proxyURL, err := url.Parse("http://" + stalledProxy.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	hc.dialer.Proxy = http.ProxyURL(proxyURL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		conn, derr := hc.dialAttemptContext(ctx, "ws://example.invalid/ws/host")
		if conn != nil {
			_ = conn.Close()
		}
		errCh <- derr
	}()

	select {
	case <-acceptedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("stalled proxy never received dial attempt")
	}

	start := time.Now()
	cancel()

	select {
	case derr := <-errCh:
		if derr == nil {
			t.Fatalf("expected error from canceled dialAttemptContext")
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("dialAttemptContext cancel took %v, want < 1s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("dialAttemptContext did not unblock after cancel")
	}

	select {
	case <-proxyClosedCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("stalled proxy socket was not closed within 1s after cancel")
	}
}

func TestHostClientProxyWiring(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	hc := NewHostClient(HostClientConfig{
		BaseURL:   DefaultRelayBaseURL,
		HostID:    "11111111-2222-3333-4444-555555555555",
		SharedKey: key,
		Logf:      func(string, ...any) {},
	})
	if hc.dialer == nil || hc.dialer.Proxy == nil {
		t.Fatalf("expected websocket dialer Proxy to be wired to http.ProxyFromEnvironment")
	}
	gotPtr := reflect.ValueOf(hc.dialer.Proxy).Pointer()
	wantPtr := reflect.ValueOf(http.ProxyFromEnvironment).Pointer()
	if gotPtr != wantPtr {
		t.Fatalf("dialer.Proxy pointer mismatch: got %x, want http.ProxyFromEnvironment %x", gotPtr, wantPtr)
	}

	// Verify the dialer actively routes WS handshakes through a configured HTTP proxy.
	var proxied atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		http.Error(w, "proxy observed", http.StatusBadGateway)
	}))
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	hc.dialer.Proxy = http.ProxyURL(proxyURL)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, _ = hc.dialer.DialContext(ctx, "ws://example.invalid/ws/host", nil)
	if proxied.Load() == 0 {
		t.Fatalf("expected dialer to send request through configured proxy")
	}
}

type relayHealth struct {
	OK              bool   `json:"ok"`
	RegisteredHosts int    `json:"registeredHosts"`
	ActiveTunnels   int    `json:"activeTunnels"`
}

func fetchRelayHealth(httpBase string) (relayHealth, error) {
	resp, err := http.Get(httpBase + "/health")
	if err != nil {
		return relayHealth{}, err
	}
	defer resp.Body.Close()
	var h relayHealth
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return relayHealth{}, err
	}
	return h, nil
}

// TestLiveRelayE2E runs a full end-to-end verification against live TapDesk relay
// (defaults to DefaultRelayBaseURL; override via TAPDESK_LIVE_RELAY_URL or skip with MACTAP_SKIP_LIVE_RELAY=1).
func TestLiveRelayE2E(t *testing.T) {
	if os.Getenv("MACTAP_SKIP_LIVE_RELAY") == "1" {
		t.Skip("skipped by MACTAP_SKIP_LIVE_RELAY=1")
	}

	relayBase := strings.TrimSpace(os.Getenv("TAPDESK_LIVE_RELAY_URL"))
	if relayBase == "" {
		relayBase = DefaultRelayBaseURL
	}
	httpBase := strings.TrimRight(relayBase, "/")
	wsBase := strings.Replace(httpBase, "https://", "wss://", 1)
	wsBase = strings.Replace(wsBase, "http://", "ws://", 1)

	hBefore, err := fetchRelayHealth(httpBase)
	if err != nil || !hBefore.OK {
		t.Fatalf("live relay /health check failed: %+v err=%v", hBefore, err)
	}

	hostID, _ := storage.NewUUIDv4()
	sharedKey := make([]byte, 32)
	_, _ = rand.Read(sharedKey)
	rfbSecret, _ := storage.GenerateRFBSecret()

	// Spin up local loopback RFB + Companion servers just like the real Windows binary
	capStub := capture.NewStubCapturer(96, 64)
	capStub.PaintRect(capture.Rect{X: 0, Y: 0, W: 96, H: 64}, 0x2A, 0x7C, 0xF0)
	rfbSrv, err := rfb.NewServer(rfb.Config{
		DesktopName:  "Win11-LiveE2E",
		Secret:       rfbSecret,
		Capturer:     capStub,
		InputBackend: input.NewPlatformBackend(),
	})
	if err != nil {
		t.Fatalf("rfb.NewServer: %v", err)
	}
	rfbPort, err := rfbSrv.StartWithFallback(0, 0)
	if err != nil {
		t.Fatalf("rfb Start: %v", err)
	}
	defer rfbSrv.Close()

	pairMgr := pairing.NewManager()
	buildBundle := func() pairing.PairingBundle {
		return pairing.PairingBundle{
			V:             2,
			Platform:      "windows",
			HostID:        hostID,
			HostName:      "Win11-LiveE2E",
			SharedKey:     base64.StdEncoding.EncodeToString(sharedKey),
			LANHosts:      []string{"192.168.1.88"},
			RelayURL:      DefaultRelayBaseURL,
			CompanionPort: 5910,
			RFBPort:       rfbPort,
			RFBSecret:     rfbSecret,
			MacUser:       "winuser",
		}
	}

	compSrv, err := companion.NewServer(companion.ServerConfig{
		SharedKey: sharedKey,
		HandlePairingRequest: func(req pairing.PairingCodeRequest, _ string) pairing.PairingCodeResponse {
			return pairMgr.HandlePairingRequest(req, buildBundle)
		},
		StatusProvider: func() companion.CompanionStatus {
			return companion.CompanionStatus{
				Platform:             "windows",
				HostID:               hostID,
				HostName:             "Win11-LiveE2E",
				Model:                "Windows PC",
				MacOSVersion:         "Windows 11",
				Username:             "winuser",
				ScreenSharingEnabled: true,
				VNCPort:              rfbPort,
				RFBPort:              rfbPort,
				CompanionPort:        5910,
				RelayConnected:       true,
				RelayURL:             DefaultRelayBaseURL,
				CompanionVersion:     companion.CompanionVersion,
				Version:              companion.CompanionVersion,
				Capabilities:         companion.DefaultCapabilities,
			}
		},
	})
	if err != nil {
		t.Fatalf("companion.NewServer: %v", err)
	}
	compPort, err := compSrv.Start(0)
	if err != nil {
		t.Fatalf("companion Start: %v", err)
	}
	defer compSrv.Close()

	connectedCh := make(chan bool, 4)
	hc := NewHostClient(HostClientConfig{
		BaseURL:               relayBase,
		HostID:                hostID,
		SharedKey:             sharedKey,
		CompanionVersion:      companion.CompanionVersion + "-e2e",
		SlotHashesProvider:    pairMgr.CurrentSlotHashes,
		RFBPortProvider:       func() uint16 { return rfbPort },
		CompanionPortProvider: func() uint16 { return compPort },
		HandlePairingRequest: func(req pairing.PairingCodeRequest, _ string) pairing.PairingCodeResponse {
			return pairMgr.HandlePairingRequest(req, buildBundle)
		},
		OnStateChange: func(ok bool) {
			select {
			case connectedCh <- ok:
			default:
			}
		},
	})
	hc.Start()
	defer hc.Stop()

	// Wait for host.registered on live relay
	select {
	case ok := <-connectedCh:
		if !ok {
			t.Fatalf("relay host failed to connect")
		}
	case <-time.After(12 * time.Second):
		t.Fatalf("timeout waiting for live relay /ws/host registration")
	}

	// Rotate code and push host.update_code
	pairMgr.RefreshCode(true)
	if err := hc.UpdateCodeSlots(pairMgr.CurrentSlotHashes()); err != nil {
		t.Fatalf("UpdateCodeSlots: %v", err)
	}
	time.Sleep(250 * time.Millisecond)

	// Step 2: Cloud 6-digit MTP2 pairing via Global Edge relay /ws/pair
	activeCode := pairMgr.CurrentSnapshot().Code
	slot := PairSlotHash(activeCode)
	pairWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/pair?slot="+url.QueryEscape(slot), nil)
	if err != nil {
		t.Fatalf("dial live /ws/pair: %v", err)
	}
	_ = pairWS.SetReadDeadline(time.Now().Add(12 * time.Second))
	var readyEnv relayEnvelope
	if err := pairWS.ReadJSON(&readyEnv); err != nil || readyEnv.Type != "pair.ready" {
		t.Fatalf("expected pair.ready, got %+v err=%v", readyEnv, err)
	}
	pairClientHS, err := pairing.NewClientHandshake(activeCode, "e2e-iphone", "iPhone 16 Pro")
	if err != nil {
		t.Fatalf("NewClientHandshake: %v", err)
	}
	reqFrame, _ := pairing.EncodeMTP2Frame(pairClientHS.Request)
	if err := pairWS.WriteMessage(websocket.BinaryMessage, reqFrame); err != nil {
		t.Fatalf("write MTP2 request: %v", err)
	}
	mt, respFrame, err := pairWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage {
		t.Fatalf("read MTP2 response: mt=%d err=%v", mt, err)
	}
	_ = pairWS.Close()

	var pairResp pairing.PairingCodeResponse
	if err := pairing.DecodeMTP2Frame(respFrame, &pairResp); err != nil {
		t.Fatalf("DecodeMTP2Frame: %v", err)
	}
	bundle, err := pairClientHS.VerifyAndUnseal(pairResp)
	if err != nil {
		t.Fatalf("VerifyAndUnseal: %v", err)
	}
	if bundle.Platform != "windows" || bundle.RFBSecret != rfbSecret || bundle.RFBPort != rfbPort {
		t.Fatalf("live MTP2 bundle contract mismatch: %+v", bundle)
	}
	bundleKey, _ := base64.StdEncoding.DecodeString(bundle.SharedKey)

	// Step 3: MT3E Companion tunnel -> status returning platform:"windows"
	compWS, compCipher := dialLiveMT3ETunnel(t, wsBase, bundle.HostID, bundleKey, "companion")
	reqBytes, _ := json.Marshal(companion.CompanionRequest{
		V: 2, ID: "live-e2e-status", TS: time.Now().Unix(), Op: "status",
	})
	ctrlFrame, _ := companion.EncodeFrame(reqBytes, bundleKey)
	sealedCtrl, _ := compCipher.Seal(ctrlFrame)
	if err := compWS.WriteMessage(websocket.BinaryMessage, sealedCtrl); err != nil {
		t.Fatalf("write companion status over MT3E: %v", err)
	}
	plainResp := readMT3EPlain(t, compWS, compCipher)
	respJSON, err := companion.DecodeFrame(plainResp, bundleKey)
	if err != nil {
		t.Fatalf("DecodeFrame companion status: %v", err)
	}
	var cResp companion.CompanionResponse
	if err := json.Unmarshal(respJSON, &cResp); err != nil || !cResp.OK || cResp.Status == nil {
		t.Fatalf("companion status response invalid: %+v err=%v", cResp, err)
	}
	if cResp.Status.Platform != "windows" || cResp.Status.RFBPort != rfbPort || cResp.Status.Version != companion.CompanionVersion {
		t.Fatalf("live companion status mismatch: %+v", cResp.Status)
	}
	_ = compWS.Close()

	// Step 4: MT3E RFB tunnel -> VNC Auth with bundle.RFBSecret -> Zlib framebuffer roundtrip!
	rfbWS, rfbCipher := dialLiveMT3ETunnel(t, wsBase, bundle.HostID, bundleKey, "rfb")
	rfbStream := newMT3EStream(rfbWS, rfbCipher)

	ver := make([]byte, 12)
	if _, err := io.ReadFull(rfbStream, ver); err != nil || string(ver) != rfb.ProtocolVersion {
		t.Fatalf("RFB over MT3E version mismatch: %q err=%v", ver, err)
	}
	rfbStream.writeOrFail(t, []byte(rfb.ProtocolVersion))
	sec := make([]byte, 2)
	_, _ = io.ReadFull(rfbStream, sec)
	if sec[0] != 1 || sec[1] != rfb.SecurityTypeVNCAuth {
		t.Fatalf("RFB over MT3E unexpected sec types: %v", sec)
	}
	rfbStream.writeOrFail(t, []byte{rfb.SecurityTypeVNCAuth})
	ch := make([]byte, 16)
	_, _ = io.ReadFull(rfbStream, ch)
	authResp, _ := rfb.VNCAuthEncrypt(ch, bundle.RFBSecret)
	rfbStream.writeOrFail(t, authResp)
	var authRes [4]byte
	_, _ = io.ReadFull(rfbStream, authRes[:])
	if binary.BigEndian.Uint32(authRes[:]) != 0 {
		t.Fatalf("RFB over MT3E VNC auth failed")
	}
	rfbStream.writeOrFail(t, []byte{1}) // ClientInit
	initHdr := make([]byte, 24)
	_, _ = io.ReadFull(rfbStream, initHdr)
	fbW := int(binary.BigEndian.Uint16(initHdr[0:2]))
	fbH := int(binary.BigEndian.Uint16(initHdr[2:4]))
	nameLen := int(binary.BigEndian.Uint32(initHdr[20:24]))
	nameBuf := make([]byte, nameLen)
	_, _ = io.ReadFull(rfbStream, nameBuf)
	if fbW != 96 || fbH != 64 {
		t.Fatalf("unexpected RFB dims %dx%d", fbW, fbH)
	}
	// Request Zlib full frame over live 5G relay MT3E tunnel
	var setEnc [8]byte
	setEnc[0] = rfb.ClientMsgSetEncodings
	binary.BigEndian.PutUint16(setEnc[2:4], 1)
	binary.BigEndian.PutUint32(setEnc[4:8], uint32(rfb.EncodingZlib))
	var fbuReq [10]byte
	fbuReq[0] = rfb.ClientMsgFramebufferUpdateRequest
	binary.BigEndian.PutUint16(fbuReq[6:8], uint16(fbW))
	binary.BigEndian.PutUint16(fbuReq[8:10], uint16(fbH))
	rfbStream.writeOrFail(t, append(setEnc[:], fbuReq[:]...))

	var fbuHdr [4]byte
	if _, err := io.ReadFull(rfbStream, fbuHdr[:]); err != nil || fbuHdr[0] != rfb.ServerMsgFramebufferUpdate {
		t.Fatalf("RFB FBU header failed: %v err=%v", fbuHdr, err)
	}
	var rectHdr [16]byte
	if _, err := io.ReadFull(rfbStream, rectHdr[:]); err != nil {
		t.Fatalf("RFB rect header failed: %v", err)
	}
	encType := int32(binary.BigEndian.Uint32(rectHdr[8:12]))
	zLen := int(binary.BigEndian.Uint32(rectHdr[12:16]))
	if encType != rfb.EncodingZlib || zLen <= 0 {
		t.Fatalf("expected Zlib rect, got enc=%d zLen=%d", encType, zLen)
	}
	zData := make([]byte, zLen)
	if _, err := io.ReadFull(rfbStream, zData); err != nil {
		t.Fatalf("read Zlib body over MT3E: %v", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(zData))
	if err != nil {
		t.Fatalf("zlib reader: %v", err)
	}
	pixels := make([]byte, fbW*fbH*4)
	if _, err := io.ReadFull(zr, pixels); err != nil {
		t.Fatalf("zlib inflate: %v", err)
	}
	if pixels[0] != 0x2A || pixels[1] != 0x7C || pixels[2] != 0xF0 {
		t.Fatalf("RFB pixel mismatch over live relay: got %02x %02x %02x", pixels[0], pixels[1], pixels[2])
	}
	_ = rfbWS.Close()

	// Step 5: Stop host & verify 0 residual hosts / 0 active tunnels on live /health
	hc.Stop()
	deadline := time.Now().Add(8 * time.Second)
	for {
		hAfter, err := fetchRelayHealth(httpBase)
		if err == nil && hAfter.RegisteredHosts == hBefore.RegisteredHosts && hAfter.ActiveTunnels == hBefore.ActiveTunnels {
			t.Logf("[PASS] Live relay E2E complete: post-cleanup hosts=%d tunnels=%d", hAfter.RegisteredHosts, hAfter.ActiveTunnels)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("post-cleanup /health did not converge: before=%+v after=%+v err=%v", hBefore, hAfter, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func dialLiveMT3ETunnel(t *testing.T, wsBase, hostID string, sharedKey []byte, target string) (*websocket.Conn, *MT3ECipher) {
	t.Helper()
	auth := HostAuthToken(sharedKey)
	u := fmt.Sprintf("%s/ws/tunnel?role=client&hostId=%s&auth=%s&target=%s",
		wsBase, url.QueryEscape(hostID), url.QueryEscape(auth), url.QueryEscape(target))
	ws, _, err := websocket.DefaultDialer.Dial(u, nil)
	if err != nil {
		t.Fatalf("dial /ws/tunnel (%s): %v", target, err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(12 * time.Second))
	var ready relayEnvelope
	if err := ws.ReadJSON(&ready); err != nil || ready.Type != "tunnel.ready" {
		t.Fatalf("expected tunnel.ready (%s), got %+v err=%v", target, ready, err)
	}
	hs, err := NewClientHandshake(sharedKey)
	if err != nil {
		t.Fatalf("MT3E NewClientHandshake: %v", err)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, hs.ClientHello); err != nil {
		t.Fatalf("write MT3E ClientHello: %v", err)
	}
	mt, sHello, err := ws.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage {
		t.Fatalf("read MT3E ServerHello: mt=%d err=%v", mt, err)
	}
	c, err := hs.Complete(sHello)
	if err != nil {
		t.Fatalf("MT3E Complete: %v", err)
	}
	return ws, c
}

func readMT3EPlain(t *testing.T, ws *websocket.Conn, c *MT3ECipher) []byte {
	t.Helper()
	_ = ws.SetReadDeadline(time.Now().Add(12 * time.Second))
	mt, enc, err := ws.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage {
		t.Fatalf("read MT3E frame: mt=%d err=%v", mt, err)
	}
	pt, err := c.Open(enc)
	if err != nil {
		t.Fatalf("MT3E Open: %v", err)
	}
	return pt
}

type mt3eStreamReader struct {
	ws *websocket.Conn
	c  *MT3ECipher
	buf bytes.Buffer
}

func newMT3EStream(ws *websocket.Conn, c *MT3ECipher) *mt3eStreamReader {
	return &mt3eStreamReader{ws: ws, c: c}
}

func (s *mt3eStreamReader) Read(p []byte) (int, error) {
	for s.buf.Len() == 0 {
		_ = s.ws.SetReadDeadline(time.Now().Add(12 * time.Second))
		mt, enc, err := s.ws.ReadMessage()
		if err != nil {
			return 0, err
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		pt, err := s.c.Open(enc)
		if err != nil {
			return 0, err
		}
		s.buf.Write(pt)
	}
	return s.buf.Read(p)
}

func (s *mt3eStreamReader) writeOrFail(t *testing.T, plain []byte) {
	t.Helper()
	sealed, err := s.c.Seal(plain)
	if err != nil {
		t.Fatalf("MT3E Seal: %v", err)
	}
	if err := s.ws.WriteMessage(websocket.BinaryMessage, sealed); err != nil {
		t.Fatalf("MT3E WriteMessage: %v", err)
	}
}
