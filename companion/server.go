package companion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mactap-windows/ade"
	"mactap-windows/pairing"
)

// RunningAppInfo matches TapDesk Companion RunningAppInfo wire schema.
type RunningAppInfo struct {
	PID      int32  `json:"pid"`
	BundleID string `json:"bundleId"`
	Name     string `json:"name"`
	IsActive bool   `json:"isActive"`
	IsHidden bool   `json:"isHidden"`
}

// CompanionStatus matches COMPANION_PROTOCOL_V2 plus pinned Windows fields:
// - "platform": "windows"
// - "rfbPort" AND "vncPort" (for both 2.6.0 and 2.5.0 clients)
// - "version": "1.0.2" AND "companionVersion": "1.0.2"
// - "screenSharingEnabled": true (RFB server is built-in)
type CompanionStatus struct {
	Platform             string   `json:"platform"`
	HostID               string   `json:"hostId,omitempty"`
	HostName             string   `json:"hostName"`
	Model                string   `json:"model"`
	MacOSVersion         string   `json:"macOSVersion"`
	Username             string   `json:"username"`
	ScreenSharingEnabled bool     `json:"screenSharingEnabled"`
	VNCPort              uint16   `json:"vncPort"`
	RFBPort              uint16   `json:"rfbPort"`
	CompanionPort        uint16   `json:"companionPort"`
	TailscaleConnected   bool     `json:"tailscaleConnected"`
	TailscaleIP          string   `json:"tailscaleIP,omitempty"`
	LANIP                string   `json:"lanIP,omitempty"`
	LANHosts             []string `json:"lanHosts,omitempty"`
	IPv6Hosts            []string `json:"ipv6Hosts,omitempty"`
	RelayConnected       bool     `json:"relayConnected"`
	RelayURL             string   `json:"relayUrl,omitempty"`
	AwakeLocked          bool     `json:"awakeLocked"`
	BatteryPercent       *int     `json:"batteryPercent,omitempty"`
	IsPluggedIn          *bool    `json:"isPluggedIn,omitempty"`
	IsCharging           *bool    `json:"isCharging,omitempty"`
	CompanionVersion     string   `json:"companionVersion"`
	Version              string   `json:"version"`
	Capabilities         []string `json:"capabilities,omitempty"`
	IsElevated           bool     `json:"isElevated"`
	ForegroundElevated   bool     `json:"foregroundElevated"`
	UIPIBlocked          bool     `json:"uipiBlocked"`
}

type CompanionRequest struct {
	V              int             `json:"v"`
	ID             string          `json:"id"`
	TS             int64           `json:"ts"`
	Nonce          string          `json:"nonce,omitempty"`
	Op             string          `json:"op"`
	Text           *string         `json:"text,omitempty"`
	Awake          *bool           `json:"awake,omitempty"`
	BundleID       string          `json:"bundleId,omitempty"`
	PID            int32           `json:"pid,omitempty"`
	WindowID       uint32          `json:"windowId,omitempty"`
	ClipHash       string          `json:"clipHash,omitempty"`
	OriginDeviceID string          `json:"originDeviceId,omitempty"`
	TransferID     string          `json:"transferId,omitempty"`
	ClientID       string          `json:"clientId,omitempty"`
	ChallengeID    string          `json:"challengeId,omitempty"`
	ADEParams      json.RawMessage `json:"adeParams,omitempty"`
}

type CompanionResponse struct {
	V              int               `json:"v"`
	ID             string            `json:"id"`
	OK             bool              `json:"ok"`
	Error          string            `json:"error,omitempty"`
	Status         *CompanionStatus  `json:"status,omitempty"`
	Text           *string           `json:"text,omitempty"`
	Apps           []RunningAppInfo  `json:"apps,omitempty"`
	MacChangeCount *int              `json:"macChangeCount,omitempty"`
	ClipKind       string            `json:"clipKind,omitempty"`
	ClipHash       string            `json:"clipHash,omitempty"`
	MimeType       string            `json:"mimeType,omitempty"`
	ByteSize       *int              `json:"byteSize,omitempty"`
	OriginDeviceID string            `json:"originDeviceId,omitempty"`
	PendingFiles   []PendingFile     `json:"pendingFiles,omitempty"`
	Type           string            `json:"type,omitempty"`
	ADECode        string            `json:"adeCode,omitempty"`
	ADEChallenge   *ade.Challenge    `json:"adeChallenge,omitempty"`
	ADEData        any               `json:"adeData,omitempty"`
	ADEEvent       *ade.EventPayload `json:"adeEvent,omitempty"`
	ErrorCode      string            `json:"errorCode,omitempty"`
	WindowID       *uint32           `json:"windowId,omitempty"`
	AppName        string            `json:"appName,omitempty"`
	Title          string            `json:"title,omitempty"`
	Frame          *WindowRect       `json:"frame,omitempty"`
	DisplayBounds  *WindowRect       `json:"displayBounds,omitempty"`
	NormalizedRect *WindowRect       `json:"normalizedRect,omitempty"`
}

type AppSwitcher interface {
	ListApps() []RunningAppInfo
	ActivateApp(bundleID string, pid int32) ([]RunningAppInfo, error)
	FocusWindow(windowID uint32, bundleID string, pid int32) (*WindowFocusResult, string, error)
}

type PowerController interface {
	SetAwake(enabled bool) error
	IsAwakeLocked() bool
	LockScreen() error
	BatteryInfo() (percent *int, pluggedIn *bool, charging *bool)
}

// ServerConfig wires CompanionServer dependencies.
type ServerConfig struct {
	SharedKey                 []byte
	StatusProvider            func() CompanionStatus
	Clipboard                 *ClipboardService
	FileTransfer              *FileTransferService
	AppSwitcher               AppSwitcher
	Power                     PowerController
	ADE                       *ade.Engine
	HandlePairingRequest      func(req pairing.PairingCodeRequest, peerIP string) pairing.PairingCodeResponse
	AllowLoopbackFileForTests bool // MUST remain false in production (Layer 3 5G relay block)
}

const (
	adeEventQueueSize    = 128
	adeCriticalQueueSize = 64
)

type queuedADEFrame struct {
	framed []byte
}

type connSession struct {
	conn       net.Conn
	writeMu    sync.Mutex
	subscribed atomic.Bool

	eventMu     sync.Mutex
	critCh      chan queuedADEFrame
	logCh       chan queuedADEFrame
	stopCh      chan struct{}
	eventClosed bool
	eventWG     sync.WaitGroup
}

func newConnSession(conn net.Conn) *connSession {
	return &connSession{conn: conn}
}

func (cs *connSession) writeFrame(framed []byte) error {
	cs.writeMu.Lock()
	defer cs.writeMu.Unlock()
	_ = cs.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := cs.conn.Write(framed)
	return err
}

func (cs *connSession) startEventWriter() {
	cs.eventMu.Lock()
	defer cs.eventMu.Unlock()
	if cs.eventClosed || cs.stopCh != nil {
		return
	}
	critCh := make(chan queuedADEFrame, adeCriticalQueueSize)
	logCh := make(chan queuedADEFrame, adeEventQueueSize)
	stopCh := make(chan struct{})
	cs.critCh = critCh
	cs.logCh = logCh
	cs.stopCh = stopCh
	cs.eventWG.Add(1)
	go func() {
		defer cs.eventWG.Done()
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			// Always prioritize critical state/guard/approval events over droppable log bursts.
			select {
			case item := <-critCh:
				if err := cs.writeFrame(item.framed); err != nil {
					_ = cs.conn.Close()
					return
				}
				continue
			default:
			}
			select {
			case <-stopCh:
				return
			case item := <-critCh:
				if err := cs.writeFrame(item.framed); err != nil {
					_ = cs.conn.Close()
					return
				}
			case item := <-logCh:
				if err := cs.writeFrame(item.framed); err != nil {
					_ = cs.conn.Close()
					return
				}
			}
		}
	}()
}

// enqueueEvent delivers an encrypted push frame asynchronously into the subscriber's bounded
// two-lane queue (dedicated critical lane + droppable log lane) so a log_append burst can never
// evict a healthy subscriber and a stalled subscriber can never block readPipe or other subscribers.
func (cs *connSession) enqueueEvent(framed []byte, droppable bool) {
	cs.eventMu.Lock()
	if cs.eventClosed || cs.stopCh == nil {
		cs.eventMu.Unlock()
		return
	}
	target := cs.critCh
	if droppable {
		target = cs.logCh
	}
	cs.eventMu.Unlock()

	select {
	case target <- queuedADEFrame{framed: framed}:
		return
	default:
		// Queue full: drop non-critical streaming log frames; evict stalled subscriber on critical lane overflow.
		if !droppable {
			_ = cs.conn.Close()
		}
	}
}

func (cs *connSession) closeEventWriter() {
	cs.eventMu.Lock()
	if cs.eventClosed {
		cs.eventMu.Unlock()
		return
	}
	cs.eventClosed = true
	stopCh := cs.stopCh
	cs.stopCh = nil
	cs.critCh = nil
	cs.logCh = nil
	cs.eventMu.Unlock()
	if stopCh != nil {
		close(stopCh)
		cs.eventWG.Wait()
	}
}

// Server implements the multiplexed TCP :5910 COMPANION_PROTOCOL_V2 server:
// - Hard private/LAN/Tailscale/loopback IP whitelist before reading first byte
// - "MTP2" -> V2 6-digit pairing handshake
// - "MTF1" -> V2.3 LAN-only PFS file/clipboard-image stream (blocked on loopback in production)
// - [4B BE len] -> AES-256-GCM control channel with ReplayGuard, windows.focus, and embedded ade.v1
type Server struct {
	cfg         ServerConfig
	ownsPower   bool
	keyMu       sync.RWMutex
	sharedKey   []byte
	replayGuard *ReplayGuard
	relayClipRL *RelayClipboardRateLimiter

	mu       sync.Mutex
	listener net.Listener
	port     uint16
	conns    map[net.Conn]*connSession
	closed   bool
	wg       sync.WaitGroup
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.SharedKey) != KeyByteCount {
		return nil, ErrInvalidKeyLength
	}
	if cfg.Clipboard == nil {
		cfg.Clipboard = NewClipboardService(nil, "")
	}
	if cfg.FileTransfer == nil {
		cfg.FileTransfer = NewFileTransferService("")
	}
	if cfg.AppSwitcher == nil {
		cfg.AppSwitcher = NewPlatformAppSwitcher()
	}
	ownsPower := false
	if cfg.Power == nil {
		cfg.Power = NewPlatformPowerController()
		ownsPower = true
	}
	srv := &Server{
		cfg:         cfg,
		ownsPower:   ownsPower,
		sharedKey:   append([]byte(nil), cfg.SharedKey...),
		replayGuard: NewReplayGuard(),
		relayClipRL: NewRelayClipboardRateLimiter(),
		conns:       make(map[net.Conn]*connSession),
	}
	if cfg.ADE != nil {
		cfg.ADE.SetEventSink(srv.BroadcastADEEvent)
	}
	return srv, nil
}

func (s *Server) Start(port uint16) (uint16, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return 0, err
	}
	actual := uint16(ln.Addr().(*net.TCPAddr).Port)
	s.mu.Lock()
	s.listener = ln
	s.port = actual
	s.closed = false
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return actual, nil
}

func (s *Server) Port() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.listener
	s.listener = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	if s.ownsPower {
		if c, ok := s.cfg.Power.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}
	return nil
}

func (s *Server) currentKey() []byte {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	out := make([]byte, len(s.sharedKey))
	copy(out, s.sharedKey)
	return out
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// Hard IP whitelist gate before reading the first byte
		if !IsAllowedPeerAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(true)
		}
		cs := newConnSession(conn)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = cs
		s.mu.Unlock()

		s.wg.Add(1)
		go func(sess *connSession) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, sess.conn)
				s.mu.Unlock()
				_ = sess.conn.Close()
				sess.closeEventWriter()
			}()
			s.handleConn(sess)
		}(cs)
	}
}

// BroadcastADEEvent pushes an encrypted ade.v1 server event asynchronously ONLY to connections
// that explicitly opted in via `op: "ade.subscribe"`. Unsubscribed connections never receive push frames,
// and a stalled subscriber can never block readPipe or healthy subscribers.
func (s *Server) BroadcastADEEvent(ev ade.EventPayload) {
	s.mu.Lock()
	targets := make([]*connSession, 0, len(s.conns))
	for _, cs := range s.conns {
		if cs.subscribed.Load() {
			targets = append(targets, cs)
		}
	}
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	env := CompanionResponse{
		V:        ProtocolVersionV2,
		ID:       "",
		OK:       true,
		Type:     "event",
		ADEEvent: &ev,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return
	}
	key := s.currentKey()
	droppable := ev.Event == "log_append"
	for _, cs := range targets {
		framed, err := EncodeFrame(raw, key)
		if err != nil {
			continue
		}
		cs.enqueueEvent(framed, droppable)
	}
}

func (s *Server) handleConn(cs *connSession) {
	conn := cs.conn
	peerIP := DisplayPeerIP(conn.RemoteAddr())
	isLoopback := IsLoopbackPeerAddr(conn.RemoteAddr())

	for {
		idleTimeout := 60 * time.Second
		if cs.subscribed.Load() {
			idleTimeout = 10 * time.Minute
		}
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}

		if hdr == pairing.MTP2Magic {
			s.handleMTP2(conn, peerIP)
			return
		}
		if hdr == MTF1Magic {
			s.handleMTF1(conn, peerIP, isLoopback)
			return
		}

		payloadLen, err := ParseFrameLength(hdr[:])
		if err != nil {
			return
		}
		enc := make([]byte, payloadLen)
		if _, err := io.ReadFull(conn, enc); err != nil {
			return
		}
		key := s.currentKey()
		plain, err := OpenPayload(enc, key)
		if err != nil {
			return
		}

		resp := s.handleControlRequest(cs, plain, peerIP, isLoopback)
		respJSON, err := json.Marshal(resp)
		if err != nil {
			return
		}
		framed, err := EncodeFrame(respJSON, s.currentKey())
		if err != nil {
			return
		}
		if err := cs.writeFrame(framed); err != nil {
			return
		}
	}
}

func (s *Server) handleMTP2(conn net.Conn, peerIP string) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	jsonLen, err := pairing.ParseMTP2Length(lenBuf[:])
	if err != nil {
		return
	}
	raw := make([]byte, jsonLen)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return
	}
	var req pairing.PairingCodeRequest
	var resp pairing.PairingCodeResponse
	if err := json.Unmarshal(raw, &req); err != nil {
		resp = pairing.PairingCodeResponse{V: pairing.ProtocolVersionV2, OK: false, Status: "invalid_request"}
	} else if s.cfg.HandlePairingRequest != nil {
		resp = s.cfg.HandlePairingRequest(req, peerIP)
	} else {
		resp = pairing.PairingCodeResponse{V: pairing.ProtocolVersionV2, OK: false, Status: "expired"}
	}
	frame, err := pairing.EncodeMTP2Frame(resp)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write(frame)
}

func (s *Server) handleControlRequest(cs *connSession, plain []byte, peerIP string, isLoopback bool) CompanionResponse {
	var req CompanionRequest
	if err := json.Unmarshal(plain, &req); err != nil {
		return CompanionResponse{V: ProtocolVersionV1, OK: false, Error: "Invalid JSON request schema."}
	}
	if req.V != ProtocolVersionV1 && req.V != ProtocolVersionV2 {
		return CompanionResponse{V: ProtocolVersionV1, ID: req.ID, OK: false, Error: fmt.Sprintf("Unsupported protocol version %d.", req.V)}
	}
	if err := s.replayGuard.ValidateAndRecord(req.ID, req.TS); err != nil {
		return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: err.Error()}
	}

	getStatus := func() *CompanionStatus {
		if s.cfg.StatusProvider != nil {
			st := s.cfg.StatusProvider()
			st.Platform = pairing.PlatformWindows
			st.ScreenSharingEnabled = true
			st.CompanionVersion = CompanionVersion
			st.Version = CompanionVersion
			if len(st.Capabilities) == 0 {
				st.Capabilities = Capabilities(s.cfg.ADE != nil)
			}
			return &st
		}
		return &CompanionStatus{
			Platform:             pairing.PlatformWindows,
			HostName:             "Windows",
			ScreenSharingEnabled: true,
			CompanionVersion:     CompanionVersion,
			Version:              CompanionVersion,
			Capabilities:         Capabilities(s.cfg.ADE != nil),
		}
	}

	switch req.Op {
	case "ping":
		return CompanionResponse{V: req.V, ID: req.ID, OK: true}

	case "status":
		return CompanionResponse{V: req.V, ID: req.ID, OK: true, Status: getStatus()}

	case "clipboard.meta":
		meta := s.cfg.Clipboard.ReadMetadata()
		pending := s.cfg.FileTransfer.ListPendingFiles()
		cc := meta.MacChangeCount
		bs := meta.ByteSize
		return CompanionResponse{
			V:              req.V,
			ID:             req.ID,
			OK:             true,
			MacChangeCount: &cc,
			ClipKind:       meta.ClipKind,
			ClipHash:       meta.ClipHash,
			MimeType:       meta.MimeType,
			ByteSize:       &bs,
			OriginDeviceID: meta.OriginDeviceID,
			PendingFiles:   pending,
		}

	case "file.pending.list":
		return CompanionResponse{
			V:            req.V,
			ID:           req.ID,
			OK:           true,
			PendingFiles: s.cfg.FileTransfer.ListPendingFiles(),
		}

	case "file.pending.dismiss":
		if strings.TrimSpace(req.TransferID) == "" {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "Missing required 'transferId' field."}
		}
		s.cfg.FileTransfer.DismissPendingFile(req.TransferID)
		return CompanionResponse{
			V:            req.V,
			ID:           req.ID,
			OK:           true,
			PendingFiles: s.cfg.FileTransfer.ListPendingFiles(),
		}

	case "clipboard.push":
		if req.Text == nil {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "Missing required 'text' field for clipboard.push."}
		}
		text := *req.Text
		byteLen := len(text)
		if isLoopback {
			if !s.relayClipRL.TryConsume() {
				return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "rate_limited"}
			}
			if byteLen > MaxRelayClipboardText {
				return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "relay_text_limit_exceeded"}
			}
		} else if byteLen > MaxLANClipboardText {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "text_limit_exceeded"}
		}

		res, err := s.cfg.Clipboard.WriteRemoteText(text, req.ClipHash, req.OriginDeviceID)
		st := getStatus()
		if err != nil {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: err.Error(), Status: st}
		}
		cc := res.MacChangeCount
		bs := res.ByteSize
		return CompanionResponse{
			V:              req.V,
			ID:             req.ID,
			OK:             true,
			Status:         st,
			MacChangeCount: &cc,
			ClipKind:       ClipboardKindText,
			ClipHash:       res.ClipHash,
			MimeType:       "text/plain; charset=utf-8",
			ByteSize:       &bs,
			OriginDeviceID: req.OriginDeviceID,
		}

	case "clipboard.pull":
		if isLoopback {
			if !s.relayClipRL.TryConsume() {
				return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "rate_limited"}
			}
		}
		snap := s.cfg.Clipboard.ReadTextSnapshot()
		meta := snap.Meta
		st := getStatus()
		cc := meta.MacChangeCount
		bs := meta.ByteSize

		if isLoopback {
			if meta.ClipKind == ClipboardKindImage {
				return CompanionResponse{
					V: req.V, ID: req.ID, OK: false, Error: "lan_only_required",
					Status: st, MacChangeCount: &cc, ClipKind: meta.ClipKind,
					ClipHash: meta.ClipHash, MimeType: meta.MimeType, ByteSize: &bs,
					OriginDeviceID: meta.OriginDeviceID,
				}
			}
			if meta.ClipKind == ClipboardKindText && meta.ByteSize > MaxRelayClipboardText {
				return CompanionResponse{
					V: req.V, ID: req.ID, OK: false, Error: "relay_text_limit_exceeded",
					Status: st, MacChangeCount: &cc, ClipKind: meta.ClipKind,
					ClipHash: meta.ClipHash, MimeType: meta.MimeType, ByteSize: &bs,
					OriginDeviceID: meta.OriginDeviceID,
				}
			}
		} else if meta.ClipKind == ClipboardKindText && meta.ByteSize > MaxLANClipboardText {
			return CompanionResponse{
				V: req.V, ID: req.ID, OK: false, Error: "text_limit_exceeded",
				Status: st, MacChangeCount: &cc, ClipKind: meta.ClipKind,
				ClipHash: meta.ClipHash, MimeType: meta.MimeType, ByteSize: &bs,
				OriginDeviceID: meta.OriginDeviceID,
			}
		}

		txt := snap.Text
		errStr := ""
		if meta.ClipKind == ClipboardKindEmpty {
			errStr = "Windows clipboard currently contains no plain text."
		}
		return CompanionResponse{
			V: req.V, ID: req.ID, OK: true, Error: errStr,
			Status: st, Text: &txt, MacChangeCount: &cc,
			ClipKind: meta.ClipKind, ClipHash: meta.ClipHash,
			MimeType: meta.MimeType, ByteSize: &bs, OriginDeviceID: meta.OriginDeviceID,
		}

	case "awake.set":
		if req.Awake == nil {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: "Missing required 'awake' boolean."}
		}
		if err := s.cfg.Power.SetAwake(*req.Awake); err != nil {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: err.Error(), Status: getStatus()}
		}
		return CompanionResponse{V: req.V, ID: req.ID, OK: true, Status: getStatus()}

	case "screen.lock":
		if err := s.cfg.Power.LockScreen(); err != nil {
			return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: err.Error(), Status: getStatus()}
		}
		return CompanionResponse{V: req.V, ID: req.ID, OK: true, Status: getStatus()}

	case "apps.list":
		return CompanionResponse{V: req.V, ID: req.ID, OK: true, Apps: s.cfg.AppSwitcher.ListApps()}

	case "apps.activate":
		apps, err := s.cfg.AppSwitcher.ActivateApp(req.BundleID, req.PID)
		if err != nil {
			return CompanionResponse{
				V:         req.V,
				ID:        req.ID,
				OK:        false,
				Error:     err.Error(),
				ErrorCode: ErrorCodeOf(err),
			}
		}
		return CompanionResponse{V: req.V, ID: req.ID, OK: true, Apps: apps}

	case "windows.focus":
		res, errCode, err := s.cfg.AppSwitcher.FocusWindow(req.WindowID, req.BundleID, req.PID)
		if err != nil {
			return CompanionResponse{
				V:         req.V,
				ID:        req.ID,
				OK:        false,
				Error:     err.Error(),
				ErrorCode: errCode,
			}
		}
		wid := res.WindowID
		frame := res.Frame
		disp := res.DisplayBounds
		norm := res.NormalizedRect
		return CompanionResponse{
			V:              req.V,
			ID:             req.ID,
			OK:             true,
			WindowID:       &wid,
			AppName:        res.AppName,
			Title:          res.Title,
			Frame:          &frame,
			DisplayBounds:  &disp,
			NormalizedRect: &norm,
		}

	case "ade.subscribe":
		if cs != nil {
			cs.startEventWriter()
			cs.subscribed.Store(true)
		}
		return CompanionResponse{
			V:       req.V,
			ID:      req.ID,
			OK:      true,
			ADEData: map[string]any{"subscribed": true},
		}

	case "ade.unsubscribe":
		if cs != nil {
			cs.subscribed.Store(false)
		}
		return CompanionResponse{
			V:       req.V,
			ID:      req.ID,
			OK:      true,
			ADEData: map[string]any{"subscribed": false},
		}

	default:
		if strings.HasPrefix(req.Op, "ade.") {
			if s.cfg.ADE == nil {
				return CompanionResponse{
					V:       req.V,
					ID:      req.ID,
					OK:      false,
					Error:   "AI Agent Cockpit is not enabled on this host.",
					ADECode: "HELPER_DISABLED",
				}
			}
			clientID := strings.TrimSpace(req.ClientID)
			if clientID == "" {
				clientID = strings.TrimSpace(req.OriginDeviceID)
			}
			if clientID == "" {
				if isLoopback {
					clientID = "relay-client"
				} else {
					clientID = peerIP
				}
			}
			params := req.ADEParams
			if len(params) == 0 {
				params = json.RawMessage(`{}`)
			}
			adeRes := s.cfg.ADE.SafeDispatch(context.Background(), ade.Request{
				ID:          req.ID,
				ClientID:    clientID,
				Method:      req.Op,
				Params:      params,
				ChallengeID: req.ChallengeID,
			})
			return CompanionResponse{
				V:            req.V,
				ID:           req.ID,
				OK:           adeRes.OK,
				Error:        adeRes.Error,
				ADECode:      adeRes.Code,
				ADEChallenge: adeRes.Challenge,
				ADEData:      adeRes.Data,
			}
		}
		return CompanionResponse{V: req.V, ID: req.ID, OK: false, Error: fmt.Sprintf("Unknown operation '%s'.", req.Op)}
	}
}

// --- MTF1 LAN Streaming Handler (with Layer 3 loopback 5G relay block) ---

func (s *Server) handleMTF1(conn net.Conn, _ string, isLoopback bool) {
	var rest [MTF1HandshakeLength - 4]byte
	if _, err := io.ReadFull(conn, rest[:]); err != nil {
		return
	}
	clientHello := make([]byte, MTF1HandshakeLength)
	copy(clientHello[0:4], MTF1Magic[:])
	copy(clientHello[4:], rest[:])

	serverHello, streamCipher, err := AcceptMTF1Handshake(clientHello, s.currentKey())
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(serverHello); err != nil {
		return
	}

	ft, payload, err := readMTF1Frame(conn, streamCipher)
	if err != nil || ft != MTF1TypeOffer {
		return
	}
	var offer MTF1OfferPayload
	if err := json.Unmarshal(payload, &offer); err != nil {
		return
	}

	// Layer 3 Hard Gate: reject MTF1 over loopback (5G relay bridge) in production.
	if isLoopback && !s.cfg.AllowLoopbackFileForTests {
		sendMTF1Reject(conn, streamCipher, offer.TransferID, "lan_only_required",
			"File and image transfers require LAN or Tailscale direct connection.")
		return
	}

	switch offer.Direction + "|" + offer.Purpose {
	case "phone_to_mac|file":
		s.handleMTF1IncomingFile(conn, streamCipher, offer)
	case "mac_to_phone|file":
		s.handleMTF1OutgoingFile(conn, streamCipher, offer)
	case "phone_to_mac|clipboard_image":
		s.handleMTF1IncomingClipImage(conn, streamCipher, offer)
	case "mac_to_phone|clipboard_image":
		s.handleMTF1OutgoingClipImage(conn, streamCipher, offer)
	default:
		sendMTF1Reject(conn, streamCipher, offer.TransferID, "declined", "Unsupported transfer direction or purpose.")
	}
}

func (s *Server) handleMTF1IncomingFile(conn net.Conn, sc *MTF1StreamCipher, offer MTF1OfferPayload) {
	if offer.TotalBytes == nil || *offer.TotalBytes < 0 || *offer.TotalBytes > MaxLANFileBytes {
		sendMTF1Reject(conn, sc, offer.TransferID, "size_limit", "File exceeds 500 MiB LAN transfer limit.")
		return
	}
	totalBytes := *offer.TotalBytes
	if !s.cfg.FileTransfer.TryAcquireSlot() {
		sendMTF1Reject(conn, sc, offer.TransferID, "busy", "Maximum concurrent transfers reached.")
		return
	}
	defer s.cfg.FileTransfer.ReleaseSlot()

	part, err := s.cfg.FileTransfer.PrepareIncomingPart(offer.TransferID, offer.FileName)
	if err != nil {
		code := "declined"
		if errors.Is(err, ErrPathTraversalBlocked) {
			code = "declined"
		}
		sendMTF1Reject(conn, sc, offer.TransferID, code, err.Error())
		return
	}
	finalized := false
	defer func() {
		if !finalized {
			s.cfg.FileTransfer.CleanupPart(part)
		}
	}()

	accept := MTF1AcceptPayload{
		TransferID:   offer.TransferID,
		MaxChunkSize: MTF1MaxChunkSize,
		FileName:     part.SanitizedFileName,
		MimeType:     offer.MimeType,
		TotalBytes:   &totalBytes,
	}
	if err := writeMTF1JSON(conn, sc, MTF1TypeAccept, accept); err != nil {
		return
	}

	hasher := sha256.New()
	var received, lastAcked int64
	chunksSinceAck := 0

	for {
		ft, payload, err := readMTF1Frame(conn, sc)
		if err != nil {
			return
		}
		switch ft {
		case MTF1TypeChunk:
			if len(payload) == 0 || len(payload) > MTF1MaxChunkSize || received+int64(len(payload)) > totalBytes {
				sendMTF1Reject(conn, sc, offer.TransferID, "size_limit", "Chunk size or total size exceeded.")
				return
			}
			if _, err := part.File.Write(payload); err != nil {
				sendMTF1Reject(conn, sc, offer.TransferID, "disk_full", "Disk write failed.")
				return
			}
			hasher.Write(payload)
			received += int64(len(payload))
			chunksSinceAck++
			if received-lastAcked >= MTF1ProgressAckIntervalByte || chunksSinceAck >= MTF1ProgressAckChunkCadence {
				_ = writeMTF1JSON(conn, sc, MTF1TypeProgressAck, MTF1ProgressAckPayload{
					TransferID:    offer.TransferID,
					ReceivedBytes: received,
				})
				lastAcked = received
				chunksSinceAck = 0
			}
		case MTF1TypeFinish:
			var fin MTF1FinishPayload
			if err := json.Unmarshal(payload, &fin); err != nil {
				sendMTF1Reject(conn, sc, offer.TransferID, "integrity_failed", "Malformed FINISH payload.")
				return
			}
			actual := hex.EncodeToString(hasher.Sum(nil))
			if received != totalBytes || len(fin.SHA256) != 64 || !strings.EqualFold(actual, fin.SHA256) {
				s.cfg.FileTransfer.CleanupPart(part)
				finalized = true
				sendMTF1Reject(conn, sc, offer.TransferID, "integrity_failed", "SHA-256 verification failed.")
				return
			}
			rec, err := s.cfg.FileTransfer.FinalizeIncomingPart(part, received)
			finalized = true
			if err != nil {
				sendMTF1Reject(conn, sc, offer.TransferID, "declined", err.Error())
				return
			}
			_ = writeMTF1JSON(conn, sc, MTF1TypeComplete, MTF1CompletePayload{
				TransferID: offer.TransferID,
				SavedName:  rec.FileName,
				ByteSize:   rec.ByteSize,
			})
			return
		case MTF1TypeCancel:
			s.cfg.FileTransfer.CleanupPart(part)
			finalized = true
			return
		default:
			return
		}
	}
}

func (s *Server) handleMTF1OutgoingFile(conn net.Conn, sc *MTF1StreamCipher, offer MTF1OfferPayload) {
	if !s.cfg.FileTransfer.TryAcquireSlot() {
		sendMTF1Reject(conn, sc, offer.TransferID, "busy", "Maximum concurrent transfers reached.")
		return
	}
	defer s.cfg.FileTransfer.ReleaseSlot()

	pf, fpath, ok := s.cfg.FileTransfer.ResolvePendingFile(offer.TransferID)
	if !ok {
		sendMTF1Reject(conn, sc, offer.TransferID, "not_found", "Pending file not found or expired.")
		return
	}
	f, err := os.Open(fpath)
	if err != nil {
		sendMTF1Reject(conn, sc, offer.TransferID, "not_found", "Unable to open queued file.")
		return
	}
	defer f.Close()

	chunkSize := MTF1MaxChunkSize
	if offer.ChunkSize != nil && *offer.ChunkSize >= 1024 && *offer.ChunkSize < chunkSize {
		chunkSize = *offer.ChunkSize
	}
	tb := pf.TotalBytes
	if err := writeMTF1JSON(conn, sc, MTF1TypeAccept, MTF1AcceptPayload{
		TransferID:   offer.TransferID,
		MaxChunkSize: chunkSize,
		FileName:     pf.FileName,
		MimeType:     pf.MimeType,
		TotalBytes:   &tb,
	}); err != nil {
		return
	}

	hasher := sha256.New()
	buf := make([]byte, chunkSize)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			hasher.Write(buf[:n])
			frame, err := sc.SealFrame(MTF1TypeChunk, buf[:n])
			if err != nil {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := conn.Write(frame); err != nil {
				return
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return
		}
	}
	if err := writeMTF1JSON(conn, sc, MTF1TypeFinish, MTF1FinishPayload{
		TransferID: offer.TransferID,
		SHA256:     hex.EncodeToString(hasher.Sum(nil)),
	}); err != nil {
		return
	}
	for {
		ft, _, err := readMTF1Frame(conn, sc)
		if err != nil {
			return
		}
		if ft == MTF1TypeProgressAck {
			continue
		}
		if ft == MTF1TypeComplete {
			s.cfg.FileTransfer.DismissPendingFile(offer.TransferID)
		}
		return
	}
}

func (s *Server) handleMTF1IncomingClipImage(conn net.Conn, sc *MTF1StreamCipher, offer MTF1OfferPayload) {
	if offer.TotalBytes == nil || *offer.TotalBytes <= 0 || *offer.TotalBytes > MaxClipboardImageBytes {
		sendMTF1Reject(conn, sc, offer.TransferID, "size_limit", "Clipboard image must be 1 B ... 10 MiB.")
		return
	}
	totalBytes := *offer.TotalBytes
	if !s.cfg.FileTransfer.TryAcquireSlot() {
		sendMTF1Reject(conn, sc, offer.TransferID, "busy", "Maximum concurrent transfers reached.")
		return
	}
	defer s.cfg.FileTransfer.ReleaseSlot()

	if err := writeMTF1JSON(conn, sc, MTF1TypeAccept, MTF1AcceptPayload{
		TransferID:   offer.TransferID,
		MaxChunkSize: MTF1MaxChunkSize,
		MimeType:     "image/png",
		TotalBytes:   &totalBytes,
	}); err != nil {
		return
	}

	buf := make([]byte, 0, totalBytes)
	hasher := sha256.New()
	for {
		ft, payload, err := readMTF1Frame(conn, sc)
		if err != nil {
			return
		}
		switch ft {
		case MTF1TypeChunk:
			if int64(len(buf)+len(payload)) > totalBytes {
				sendMTF1Reject(conn, sc, offer.TransferID, "size_limit", "Image exceeded totalBytes.")
				return
			}
			buf = append(buf, payload...)
			hasher.Write(payload)
		case MTF1TypeFinish:
			var fin MTF1FinishPayload
			if err := json.Unmarshal(payload, &fin); err != nil {
				sendMTF1Reject(conn, sc, offer.TransferID, "integrity_failed", "Malformed FINISH.")
				return
			}
			actual := hex.EncodeToString(hasher.Sum(nil))
			if int64(len(buf)) != totalBytes || !strings.EqualFold(actual, fin.SHA256) {
				sendMTF1Reject(conn, sc, offer.TransferID, "integrity_failed", "SHA-256 mismatch.")
				return
			}
			if _, err := s.cfg.Clipboard.WriteRemoteImagePNG(buf, offer.ClipHash, offer.OriginDeviceID); err != nil {
				sendMTF1Reject(conn, sc, offer.TransferID, "declined", err.Error())
				return
			}
			_ = writeMTF1JSON(conn, sc, MTF1TypeComplete, MTF1CompletePayload{
				TransferID: offer.TransferID,
				ByteSize:   totalBytes,
			})
			return
		default:
			return
		}
	}
}

func (s *Server) handleMTF1OutgoingClipImage(conn net.Conn, sc *MTF1StreamCipher, offer MTF1OfferPayload) {
	if !s.cfg.FileTransfer.TryAcquireSlot() {
		sendMTF1Reject(conn, sc, offer.TransferID, "busy", "Maximum concurrent transfers reached.")
		return
	}
	defer s.cfg.FileTransfer.ReleaseSlot()

	snap, err := s.cfg.Clipboard.ReadImagePNG()
	if err != nil {
		code := "not_found"
		if errors.Is(err, ErrClipboardImageTooBig) {
			code = "size_limit"
		}
		sendMTF1Reject(conn, sc, offer.TransferID, code, err.Error())
		return
	}
	chunkSize := MTF1MaxChunkSize
	if offer.ChunkSize != nil && *offer.ChunkSize >= 1024 && *offer.ChunkSize < chunkSize {
		chunkSize = *offer.ChunkSize
	}
	tb := int64(len(snap.PNGData))
	if err := writeMTF1JSON(conn, sc, MTF1TypeAccept, MTF1AcceptPayload{
		TransferID:   offer.TransferID,
		MaxChunkSize: chunkSize,
		FileName:     "clipboard.png",
		MimeType:     "image/png",
		TotalBytes:   &tb,
	}); err != nil {
		return
	}
	for off := 0; off < len(snap.PNGData); off += chunkSize {
		end := off + chunkSize
		if end > len(snap.PNGData) {
			end = len(snap.PNGData)
		}
		frame, err := sc.SealFrame(MTF1TypeChunk, snap.PNGData[off:end])
		if err != nil {
			return
		}
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
	_ = writeMTF1JSON(conn, sc, MTF1TypeFinish, MTF1FinishPayload{
		TransferID: offer.TransferID,
		SHA256:     LowerHexSHA256(snap.PNGData),
	})
	_, _, _ = readMTF1Frame(conn, sc)
}

func readMTF1Frame(conn net.Conn, sc *MTF1StreamCipher) (byte, []byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	n, err := ParseMTF1BodyLength(hdr[:])
	if err != nil {
		return 0, nil, err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, nil, err
	}
	return sc.OpenBody(body)
}

func writeMTF1JSON(conn net.Conn, sc *MTF1StreamCipher, frameType byte, v any) error {
	wire, err := sc.SealJSONFrame(frameType, v)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err = conn.Write(wire)
	return err
}

func sendMTF1Reject(conn net.Conn, sc *MTF1StreamCipher, transferID, code, msg string) {
	_ = writeMTF1JSON(conn, sc, MTF1TypeReject, MTF1RejectPayload{
		TransferID: transferID,
		Code:       code,
		Message:    msg,
	})
}
