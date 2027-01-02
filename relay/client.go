package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"mactap-windows/companion"
	"mactap-windows/pairing"
)

// CompanionTunnelPrefixGate is Layer 2 of the 3-layer 5G relay file block:
// inspects the first 4 plaintext bytes of any target=="companion" tunnel (including split frames)
// and rejects "MTF1" before forwarding a single byte to local 127.0.0.1:5910.
type CompanionTunnelPrefixGate struct {
	decided bool
	blocked bool
	buf     []byte
}

// Ingest processes plaintext bytes; returns (forwardBytes, blocked).
func (g *CompanionTunnelPrefixGate) Ingest(chunk []byte) ([]byte, bool) {
	if g.blocked {
		return nil, true
	}
	if g.decided {
		return chunk, false
	}
	if len(chunk) == 0 {
		return nil, false
	}
	g.buf = append(g.buf, chunk...)
	if len(g.buf) < 4 {
		return nil, false
	}
	if [4]byte(g.buf[0:4]) == companion.MTF1Magic {
		g.blocked = true
		g.decided = true
		g.buf = nil
		return nil, true
	}
	out := g.buf
	g.buf = nil
	g.decided = true
	return out, false
}

// HostClientConfig configures the persistent RELAY_PROTOCOL_V3 host client.
type HostClientConfig struct {
	BaseURL              string
	HostID               string
	SharedKey            []byte
	CompanionVersion     string
	SlotHashesProvider   func() pairing.SlotHashes
	IPv6Provider         func() []string
	RFBPortProvider      func() uint16
	CompanionPortProvider func() uint16
	HandlePairingRequest  func(req pairing.PairingCodeRequest, peerIP string) pairing.PairingCodeResponse
	OnStateChange         func(connected bool)
	Logf                  func(format string, args ...any)
	DialLogInterval       time.Duration
	HeartbeatInterval     time.Duration
}

type hostOutboundMsg struct {
	Type             string   `json:"type"`
	HostID           string   `json:"hostId,omitempty"`
	HostAuthToken    string   `json:"hostAuthToken,omitempty"`
	PairSlotHash     string   `json:"pairSlotHash,omitempty"`
	PrevPairSlotHash string   `json:"prevPairSlotHash,omitempty"`
	IPv6Candidates   []string `json:"ipv6Candidates,omitempty"`
	CompanionVersion string   `json:"companionVersion,omitempty"`
	TS               int64    `json:"ts,omitempty"`
}

type relayEnvelope struct {
	Type      string `json:"type"`
	OK        bool   `json:"ok"`
	TTLSec    int    `json:"ttlSec"`
	TS        int64  `json:"ts"`
	SessionID string `json:"sessionId"`
	Target    string `json:"target"`
}

type dialLogKey struct {
	kind    string
	safeURL string
}

type dialLogState struct {
	lastAt     time.Time
	suppressed int
}

const maxDialLogStates = 32

// HostClient maintains persistent /ws/host signaling, cloud MTP2 pairing, and MT3E E2EE tunnels.
type HostClient struct {
	cfg         HostClientConfig
	dialer      *websocket.Dialer
	reconnectCh chan struct{}

	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	attemptCancel context.CancelFunc
	urlGen        uint64
	ctrlConn      *websocket.Conn
	ctrlWrite     sync.Mutex
	connected     bool
	dialLogStates map[dialLogKey]*dialLogState
	wg            sync.WaitGroup
}

var (
	embeddedURLRe     = regexp.MustCompile(`(?i)\b(?:wss?|https?)://[^\s"'<>]+`)
	sensitiveKVLogRe  = regexp.MustCompile(`(?i)\b(auth|hostauthtoken|token|secret|password|passcode|sharedkey|key|session|slot)=([^\s&"'<>]+)`)
)

// RedactURLForLog strips userinfo, query parameters, and fragments from a relay URL for safe logging.
func RedactURLForLog(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "<empty-relay-url>"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<invalid-relay-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func sanitizeDialError(err error) string {
	if err == nil {
		return ""
	}
	s := embeddedURLRe.ReplaceAllStringFunc(err.Error(), RedactURLForLog)
	s = sensitiveKVLogRe.ReplaceAllString(s, "${1}=[REDACTED]")
	return s
}

func (c *HostClient) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

func (c *HostClient) resetDialLogState() {
	c.mu.Lock()
	clear(c.dialLogStates)
	c.mu.Unlock()
}

func (c *HostClient) logDialError(kind, rawURL string, err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	safeURL := RedactURLForLog(rawURL)
	safeErr := sanitizeDialError(err)
	key := dialLogKey{kind: kind, safeURL: safeURL}
	now := time.Now()

	c.mu.Lock()
	interval := c.cfg.DialLogInterval
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if c.dialLogStates == nil {
		c.dialLogStates = make(map[dialLogKey]*dialLogState)
	}
	st, ok := c.dialLogStates[key]
	if ok && !st.lastAt.IsZero() && now.Sub(st.lastAt) < interval {
		st.suppressed++
		c.mu.Unlock()
		return
	}
	var suppressed int
	if ok {
		suppressed = st.suppressed
		st.lastAt = now
		st.suppressed = 0
	} else {
		if len(c.dialLogStates) >= maxDialLogStates {
			clear(c.dialLogStates)
		}
		c.dialLogStates[key] = &dialLogState{lastAt: now}
	}
	c.mu.Unlock()

	if suppressed > 0 {
		c.logf("relay: dial failed kind=%s url=%s suppressed=%d err=%s", kind, safeURL, suppressed, safeErr)
		return
	}
	c.logf("relay: dial failed kind=%s url=%s err=%s", kind, safeURL, safeErr)
}

func (c *HostClient) currentURLGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.urlGen
}

func (c *HostClient) drainReconnectCh() {
	for {
		select {
		case <-c.reconnectCh:
		default:
			return
		}
	}
}

func normalizeHostID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func NewHostClient(cfg HostClientConfig) *HostClient {
	cfg.HostID = normalizeHostID(cfg.HostID)
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultRelayBaseURL
	}
	if cfg.CompanionVersion == "" {
		cfg.CompanionVersion = companion.CompanionVersion
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 25 * time.Second
	}
	if cfg.DialLogInterval <= 0 {
		cfg.DialLogInterval = 60 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	return &HostClient{
		cfg:           cfg,
		reconnectCh:   make(chan struct{}, 1),
		dialLogStates: make(map[dialLogKey]*dialLogState),
		dialer: &websocket.Dialer{
			Proxy:            http.ProxyFromEnvironment,
			HandshakeTimeout: 12 * time.Second,
			ReadBufferSize:   32 * 1024,
			WriteBufferSize:  32 * 1024,
		},
	}
}

func (c *HostClient) Start() {
	c.mu.Lock()
	if c.cancel != nil {
		c.mu.Unlock()
		return
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	ctx := c.ctx
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.runLoop(ctx)
	}()
}

func (c *HostClient) Stop() {
	c.mu.Lock()
	cancel := c.cancel
	c.cancel = nil
	attemptCancel := c.attemptCancel
	c.attemptCancel = nil
	conn := c.ctrlConn
	c.ctrlConn = nil
	wasConn := c.connected
	c.connected = false
	c.mu.Unlock()

	if attemptCancel != nil {
		attemptCancel()
	}
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseGoingAway, "host_stop"),
			time.Now().Add(2*time.Second))
		_ = conn.Close()
	}
	c.wg.Wait()
	if wasConn && c.cfg.OnStateChange != nil {
		c.cfg.OnStateChange(false)
	}
}

func (c *HostClient) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

// BaseURL returns the currently configured relay base URL safely.
func (c *HostClient) BaseURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.BaseURL
}

// SetBaseURL updates the relay base URL, cancels any in-flight dial, wakes backoff sleep,
// and triggers an immediate reconnect if changed.
func (c *HostClient) SetBaseURL(newBaseURL string) {
	trimmed := strings.TrimSpace(newBaseURL)
	if trimmed == "" {
		trimmed = DefaultRelayBaseURL
	}
	c.mu.Lock()
	if c.cfg.BaseURL == trimmed {
		c.mu.Unlock()
		return
	}
	c.cfg.BaseURL = trimmed
	c.urlGen++
	clear(c.dialLogStates)
	attemptCancel := c.attemptCancel
	conn := c.ctrlConn
	c.mu.Unlock()

	c.logf("relay: base URL changed url=%s", RedactURLForLog(trimmed))

	if attemptCancel != nil {
		attemptCancel()
	}
	if conn != nil {
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseGoingAway, "relay_url_changed"),
			time.Now().Add(250*time.Millisecond))
		_ = conn.Close()
	}
	select {
	case c.reconnectCh <- struct{}{}:
	default:
	}
}

// UpdateCodeSlots sends host.update_code immediately if currently registered.
func (c *HostClient) UpdateCodeSlots(slots pairing.SlotHashes) error {
	c.mu.Lock()
	conn := c.ctrlConn
	ok := c.connected
	c.mu.Unlock()
	if !ok || conn == nil {
		return nil
	}
	return c.writeCtrlJSON(conn, hostOutboundMsg{
		Type:             "host.update_code",
		PairSlotHash:     slots.PairSlotHash,
		PrevPairSlotHash: slots.PrevPairSlotHash,
	})
}

func (c *HostClient) writeCtrlJSON(conn *websocket.Conn, v any) error {
	c.ctrlWrite.Lock()
	defer c.ctrlWrite.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return conn.WriteJSON(v)
}

func (c *HostClient) setConnected(v bool) {
	c.mu.Lock()
	changed := c.connected != v
	c.connected = v
	c.mu.Unlock()
	if changed && c.cfg.OnStateChange != nil {
		c.cfg.OnStateChange(v)
	}
}

// BuildWebSocketURL converts https://tapdesk-relay.oldphoto-cloudflare.workers.dev/ + path + query into wss://...
func BuildWebSocketURL(baseURL, relPath string, query url.Values) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		u.Scheme = "wss"
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	u.Path += strings.TrimPrefix(relPath, "/")
	if query != nil {
		u.RawQuery = query.Encode()
	}
	return u.String(), nil
}

func (c *HostClient) runLoop(ctx context.Context) {
	backoffs := []time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second}
	attempt := 0

	for ctx.Err() == nil {
		genBefore := c.currentURLGen()
		err := c.runOnce(ctx, genBefore)
		c.setConnected(false)
		if ctx.Err() != nil {
			return
		}
		if c.currentURLGen() != genBefore {
			attempt = 0
			c.drainReconnectCh()
			continue
		}
		if err == nil {
			attempt = 0
		} else {
			attempt++
		}
		idx := attempt - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(backoffs) {
			idx = len(backoffs) - 1
		}
		timer := time.NewTimer(backoffs[idx])
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-c.reconnectCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			attempt = 0
		case <-timer.C:
		}
	}
}

func (c *HostClient) runOnce(ctx context.Context, expectedGen uint64) error {
	attemptCtx, attemptCancel := context.WithCancel(ctx)
	defer attemptCancel()

	c.mu.Lock()
	if c.urlGen != expectedGen {
		c.mu.Unlock()
		return nil
	}
	baseURL := c.cfg.BaseURL
	c.attemptCancel = attemptCancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.urlGen == expectedGen {
			c.attemptCancel = nil
		}
		c.mu.Unlock()
	}()

	hostID := normalizeHostID(c.cfg.HostID)
	var q url.Values
	if hostID != "" {
		q = url.Values{}
		q.Set("hostId", hostID)
	}
	wsURL, err := BuildWebSocketURL(baseURL, "ws/host", q)
	if err != nil {
		c.logDialError("control", baseURL, err)
		return err
	}
	conn, err := c.dialAttemptContext(attemptCtx, wsURL)
	if err != nil {
		if attemptCtx.Err() == nil && ctx.Err() == nil {
			c.logDialError("control", wsURL, err)
		}
		return err
	}
	defer conn.Close()

	c.mu.Lock()
	if c.urlGen != expectedGen || attemptCtx.Err() != nil {
		c.mu.Unlock()
		return nil
	}
	c.ctrlConn = conn
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.ctrlConn == conn {
			c.ctrlConn = nil
		}
		c.mu.Unlock()
	}()

	var slots pairing.SlotHashes
	if c.cfg.SlotHashesProvider != nil {
		slots = c.cfg.SlotHashesProvider()
	}
	var v6 []string
	if c.cfg.IPv6Provider != nil {
		v6 = c.cfg.IPv6Provider()
	}

	reg := hostOutboundMsg{
		Type:             "host.register",
		HostID:           hostID,
		HostAuthToken:    HostAuthToken(c.cfg.SharedKey),
		PairSlotHash:     slots.PairSlotHash,
		PrevPairSlotHash: slots.PrevPairSlotHash,
		IPv6Candidates:   v6,
		CompanionVersion: c.cfg.CompanionVersion,
	}
	if err := c.writeCtrlJSON(conn, reg); err != nil {
		return err
	}

	_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))
	var regResp relayEnvelope
	if err := conn.ReadJSON(&regResp); err != nil || regResp.Type != "host.registered" || !regResp.OK {
		return fmt.Errorf("relay: registration failed: %v", err)
	}
	c.resetDialLogState()
	c.setConnected(true)

	hbCtx, hbCancel := context.WithCancel(attemptCtx)
	defer hbCancel()
	go func() {
		ticker := time.NewTicker(c.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				if err := c.writeCtrlJSON(conn, hostOutboundMsg{Type: "ping", TS: time.Now().Unix()}); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(80 * time.Second))
		mt, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		if mt != websocket.TextMessage {
			continue
		}
		var env relayEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		switch env.Type {
		case "pong":
		case "host.pair_incoming":
			if env.SessionID != "" {
				c.wg.Add(1)
				go func(sid string) {
					defer c.wg.Done()
					c.handleIncomingPair(attemptCtx, sid)
				}(env.SessionID)
			}
		case "host.tunnel_incoming":
			if env.SessionID != "" && (env.Target == "rfb" || env.Target == "companion") {
				c.wg.Add(1)
				go func(sid, target string) {
					defer c.wg.Done()
					c.handleIncomingTunnel(attemptCtx, sid, target)
				}(env.SessionID, env.Target)
			}
		}
	}
}

func (c *HostClient) dialAttemptContext(attemptCtx context.Context, wsURL string) (*websocket.Conn, error) {
	dialerCopy := *c.dialer
	var dialConnMu sync.Mutex
	var dialConn net.Conn
	var dialFinished bool

	baseDial := dialerCopy.NetDialContext
	if baseDial == nil {
		nd := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = nd.DialContext
	}
	dialerCopy.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := baseDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		dialConnMu.Lock()
		if attemptCtx.Err() != nil {
			dialConnMu.Unlock()
			_ = conn.Close()
			return nil, attemptCtx.Err()
		}
		dialConn = conn
		dialConnMu.Unlock()
		return conn, nil
	}

	stopCancel := context.AfterFunc(attemptCtx, func() {
		dialConnMu.Lock()
		if dialFinished {
			dialConnMu.Unlock()
			return
		}
		conn := dialConn
		dialConn = nil
		dialConnMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
	})

	var finishOnce sync.Once
	finishDial := func() {
		finishOnce.Do(func() {
			dialConnMu.Lock()
			dialFinished = true
			dialConn = nil
			dialConnMu.Unlock()
			stopCancel()
		})
	}
	defer finishDial()

	conn, _, err := dialerCopy.DialContext(attemptCtx, wsURL, nil)
	finishDial()
	if err != nil {
		return nil, err
	}
	if attemptCtx.Err() != nil {
		_ = conn.Close()
		return nil, attemptCtx.Err()
	}
	return conn, nil
}

func (c *HostClient) handleIncomingPair(ctx context.Context, sessionID string) {
	q := url.Values{}
	q.Set("session", sessionID)
	wsURL, err := BuildWebSocketURL(c.BaseURL(), "ws/pair-host", q)
	if err != nil {
		return
	}
	pairWS, err := c.dialAttemptContext(ctx, wsURL)
	if err != nil {
		if ctx.Err() == nil {
			c.logDialError("pair", wsURL, err)
		}
		return
	}
	defer pairWS.Close()

	// Wait for pair.ready text notification
	_ = pairWS.SetReadDeadline(time.Now().Add(15 * time.Second))
	for {
		mt, data, err := pairWS.ReadMessage()
		if err != nil {
			return
		}
		if mt == websocket.TextMessage {
			var env relayEnvelope
			if json.Unmarshal(data, &env) == nil && env.Type == "pair.ready" {
				break
			}
		}
	}

	// Receive MTP2 binary PairingCodeRequest
	var binFrame []byte
	for {
		_ = pairWS.SetReadDeadline(time.Now().Add(15 * time.Second))
		mt, data, err := pairWS.ReadMessage()
		if err != nil {
			return
		}
		if mt == websocket.BinaryMessage {
			binFrame = data
			break
		}
	}

	var req pairing.PairingCodeRequest
	var resp pairing.PairingCodeResponse
	if err := pairing.DecodeMTP2Frame(binFrame, &req); err != nil {
		resp = pairing.PairingCodeResponse{V: pairing.ProtocolVersionV2, OK: false, Status: "invalid_request"}
	} else if c.cfg.HandlePairingRequest != nil {
		resp = c.cfg.HandlePairingRequest(req, "relay")
	} else {
		resp = pairing.PairingCodeResponse{V: pairing.ProtocolVersionV2, OK: false, Status: "expired"}
	}

	outFrame, err := pairing.EncodeMTP2Frame(resp)
	if err != nil {
		return
	}
	_ = pairWS.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = pairWS.WriteMessage(websocket.BinaryMessage, outFrame)

	if c.cfg.SlotHashesProvider != nil {
		_ = c.UpdateCodeSlots(c.cfg.SlotHashesProvider())
	}
	time.Sleep(120 * time.Millisecond)
}

func (c *HostClient) handleIncomingTunnel(ctx context.Context, sessionID, target string) {
	q := url.Values{}
	q.Set("role", "host")
	q.Set("session", sessionID)
	q.Set("auth", HostAuthToken(c.cfg.SharedKey))
	wsURL, err := BuildWebSocketURL(c.BaseURL(), "ws/tunnel", q)
	if err != nil {
		return
	}
	tunWS, err := c.dialAttemptContext(ctx, wsURL)
	if err != nil {
		if ctx.Err() == nil {
			c.logDialError("tunnel", wsURL, err)
		}
		return
	}
	defer tunWS.Close()

	// Step 1: Wait for tunnel.ready
	_ = tunWS.SetReadDeadline(time.Now().Add(15 * time.Second))
	for {
		mt, data, err := tunWS.ReadMessage()
		if err != nil {
			return
		}
		if mt == websocket.TextMessage {
			var env relayEnvelope
			if json.Unmarshal(data, &env) == nil && env.Type == "tunnel.ready" {
				break
			}
		}
	}

	// Step 2: Read 84-byte MT3E ClientHello
	var clientHello []byte
	for {
		_ = tunWS.SetReadDeadline(time.Now().Add(15 * time.Second))
		mt, data, err := tunWS.ReadMessage()
		if err != nil {
			return
		}
		if mt == websocket.BinaryMessage {
			clientHello = data
			break
		}
	}

	serverHello, mtCipher, err := AcceptHandshake(clientHello, c.cfg.SharedKey)
	if err != nil {
		return
	}
	_ = tunWS.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := tunWS.WriteMessage(websocket.BinaryMessage, serverHello); err != nil {
		return
	}

	// Step 3: Dial local loopback target (127.0.0.1:rfbPort or 127.0.0.1:companionPort)
	var localPort uint16
	if target == "rfb" && c.cfg.RFBPortProvider != nil {
		localPort = c.cfg.RFBPortProvider()
	} else if target == "companion" && c.cfg.CompanionPortProvider != nil {
		localPort = c.cfg.CompanionPortProvider()
	}
	if localPort == 0 {
		return
	}
	localConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 8*time.Second)
	if err != nil {
		return
	}
	defer localConn.Close()
	if tcp, ok := localConn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	// Step 4: Full-duplex MT3E encrypted bridge with Layer 2 CompanionTunnelPrefixGate
	done := make(chan struct{}, 2)

	// Relay WS -> Local TCP
	go func() {
		defer func() { done <- struct{}{} }()
		enforceGate := target == "companion"
		var gate CompanionTunnelPrefixGate
		for {
			_ = tunWS.SetReadDeadline(time.Now().Add(10 * time.Minute))
			mt, encFrame, err := tunWS.ReadMessage()
			if err != nil {
				return
			}
			if mt != websocket.BinaryMessage {
				continue
			}
			plain, err := mtCipher.Open(encFrame)
			if err != nil {
				return
			}
			if len(plain) == 0 {
				continue
			}
			if enforceGate {
				fwd, blocked := gate.Ingest(plain)
				if blocked {
					// Layer 2 hard block: close immediately without forwarding MTF1 over 5G relay
					return
				}
				if len(fwd) == 0 {
					continue
				}
				plain = fwd
			}
			_ = localConn.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, err := localConn.Write(plain); err != nil {
				return
			}
		}
	}()

	// Local TCP -> Relay WS
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 64*1024)
		for {
			_ = localConn.SetReadDeadline(time.Now().Add(10 * time.Minute))
			n, err := localConn.Read(buf)
			if n > 0 {
				sealed, serr := mtCipher.Seal(buf[:n])
				if serr != nil {
					return
				}
				_ = tunWS.SetWriteDeadline(time.Now().Add(20 * time.Second))
				if werr := tunWS.WriteMessage(websocket.BinaryMessage, sealed); werr != nil {
					return
				}
			}
			if err != nil {
				time.Sleep(40 * time.Millisecond)
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
	case <-done:
	}
}
