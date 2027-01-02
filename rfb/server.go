package rfb

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"mactap-windows/capture"
	"mactap-windows/input"
)

const (
	ProtocolVersion = "RFB 003.008\n"

	EncodingRaw                 int32 = 0
	EncodingCopyRect            int32 = 1
	EncodingZlib                int32 = 6
	EncodingDesktopSize         int32 = -223
	EncodingExtendedDesktopSize int32 = -308

	ClientMsgSetPixelFormat           uint8 = 0
	ClientMsgSetEncodings             uint8 = 2
	ClientMsgFramebufferUpdateRequest uint8 = 3
	ClientMsgKeyEvent                 uint8 = 4
	ClientMsgPointerEvent             uint8 = 5
	ClientMsgClientCutText            uint8 = 6

	ServerMsgFramebufferUpdate uint8 = 0
	ServerMsgServerCutText     uint8 = 3
)

// PixelFormat is the 16-byte RFB PIXEL_FORMAT structure (RFC 6143 §7.4).
type PixelFormat struct {
	BitsPerPixel   uint8
	Depth          uint8
	BigEndianFlag  uint8
	TrueColourFlag uint8
	RedMax         uint16
	GreenMax       uint16
	BlueMax        uint16
	RedShift       uint8
	GreenShift     uint8
	BlueShift      uint8
}

// PixelFormatBGRA32 matches TapDesk RFBClient's native 32-bit little-endian BGRX layout.
var PixelFormatBGRA32 = PixelFormat{
	BitsPerPixel:   32,
	Depth:          24,
	BigEndianFlag:  0,
	TrueColourFlag: 1,
	RedMax:         255,
	GreenMax:       255,
	BlueMax:        255,
	RedShift:       16,
	GreenShift:     8,
	BlueShift:      0,
}

func (pf PixelFormat) Marshal() [16]byte {
	var b [16]byte
	b[0] = pf.BitsPerPixel
	b[1] = pf.Depth
	b[2] = pf.BigEndianFlag
	b[3] = pf.TrueColourFlag
	binary.BigEndian.PutUint16(b[4:6], pf.RedMax)
	binary.BigEndian.PutUint16(b[6:8], pf.GreenMax)
	binary.BigEndian.PutUint16(b[8:10], pf.BlueMax)
	b[10] = pf.RedShift
	b[11] = pf.GreenShift
	b[12] = pf.BlueShift
	return b
}

func UnmarshalPixelFormat(b []byte) (PixelFormat, error) {
	if len(b) < 16 {
		return PixelFormat{}, errors.New("rfb: short pixel format")
	}
	return PixelFormat{
		BitsPerPixel:   b[0],
		Depth:          b[1],
		BigEndianFlag:  b[2],
		TrueColourFlag: b[3],
		RedMax:         binary.BigEndian.Uint16(b[4:6]),
		GreenMax:       binary.BigEndian.Uint16(b[6:8]),
		BlueMax:        binary.BigEndian.Uint16(b[8:10]),
		RedShift:       b[10],
		GreenShift:     b[11],
		BlueShift:      b[12],
	}, nil
}

func (pf PixelFormat) isNativeBGRA32() bool {
	return pf.BitsPerPixel == 32 &&
		pf.BigEndianFlag == 0 &&
		pf.TrueColourFlag == 1 &&
		pf.RedMax == 255 && pf.GreenMax == 255 && pf.BlueMax == 255 &&
		pf.RedShift == 16 && pf.GreenShift == 8 && pf.BlueShift == 0
}

// Config configures the clean-room RFB 3.8 server.
type Config struct {
	DesktopName     string
	Secret          string
	Capturer        capture.Capturer
	InputBackend    input.Backend
	AllowPeer       func(net.Addr) bool // nil => allow all; production wires IsAllowedRFBPeerAddr
	RateLimiter     *AuthRateLimiter    // nil => DefaultRateLimitConfig()
	Logf            func(format string, args ...any)
	OnClientCutText func(string)
	ReadTimeout     time.Duration
	ZlibLevel       int
}

// Server is a clean-room RFB 3.8 server enforcing SecurityType 2 (VNC Auth).
type Server struct {
	cfg         Config
	rateLimiter *AuthRateLimiter
	mu          sync.Mutex
	listener    net.Listener
	port        uint16
	conns       map[net.Conn]struct{}
	rejectSem   chan struct{}
	closed      bool
	wg          sync.WaitGroup
}

// NewServer constructs an RFB 3.8 server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Capturer == nil {
		return nil, errors.New("rfb: nil capturer")
	}
	if len(cfg.Secret) == 0 {
		return nil, errors.New("rfb: non-empty VNC Auth secret is required (SecurityType 1 is forbidden)")
	}
	if cfg.DesktopName == "" {
		cfg.DesktopName = "TapDesk"
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 90 * time.Second
	}
	if cfg.ZlibLevel == 0 {
		cfg.ZlibLevel = zlib.BestSpeed
	}
	limiter := cfg.RateLimiter
	if limiter == nil {
		limiter = NewAuthRateLimiter(DefaultRateLimitConfig())
	}
	return &Server{
		cfg:         cfg,
		rateLimiter: limiter,
		conns:       make(map[net.Conn]struct{}),
		rejectSem:   make(chan struct{}, 32),
	}, nil
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.Logf != nil {
		s.cfg.Logf(format, args...)
	}
}

// StartWithFallback binds primaryPort (e.g. 5900), cleanly falling back to fallbackPort (e.g. 5901)
// if primaryPort is already occupied. Pass primaryPort=0 for an ephemeral test port.
func (s *Server) StartWithFallback(primaryPort, fallbackPort uint16) (uint16, error) {
	ports := []uint16{primaryPort}
	if primaryPort != 0 && fallbackPort != 0 && fallbackPort != primaryPort {
		ports = append(ports, fallbackPort)
	}
	var lastErr error
	for _, p := range ports {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p))
		if err != nil {
			lastErr = err
			continue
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
	return 0, fmt.Errorf("rfb: failed to bind ports %v: %w", ports, lastErr)
}

// Port returns the currently bound TCP port.
func (s *Server) Port() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

// Close stops accepting new connections and closes all active RFB sessions cleanly.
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
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if s.cfg.AllowPeer != nil && !s.cfg.AllowPeer(conn.RemoteAddr()) {
			s.logf("rfb: rejected peer=%s reason=disallowed_address", displayPeerIP(conn.RemoteAddr()))
			_ = conn.Close()
			continue
		}
		rlKey, allowed, reason := s.rateLimiter.AcquirePreAuth(conn.RemoteAddr())
		if !allowed {
			s.logf("rfb: rate_limited peer=%s key=%s reason=%s", displayPeerIP(conn.RemoteAddr()), rlKey, reason)
			var lockoutRem time.Duration
			if reason == "locked_out" {
				lockoutRem = s.rateLimiter.LockoutRemaining(conn.RemoteAddr())
			}
			s.sendRateLimitRejection(conn, formatRateLimitReason(reason, lockoutRem))
			continue
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(true)
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			s.rateLimiter.ReleasePreAuth(rlKey)
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.logf("rfb: accepted peer=%s key=%s", displayPeerIP(conn.RemoteAddr()), rlKey)

		s.wg.Add(1)
		go func(c net.Conn, key string) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			s.serveConn(c, key)
		}(conn, rlKey)
	}
}

func formatRateLimitReason(reason string, lockoutRem time.Duration) string {
	switch reason {
	case "locked_out":
		mins := int((lockoutRem + time.Minute - 1) / time.Minute)
		if mins < 1 {
			mins = 1
		}
		return fmt.Sprintf("Too many attempts; try again in %dm", mins)
	case "per_key_preauth_limit", "global_preauth_limit":
		return "Too many concurrent connection attempts; try again shortly"
	default:
		return "Connection rate limited; try again shortly"
	}
}

func buildRFBRejectionBody(reason string) []byte {
	body := make([]byte, 1+4+len(reason))
	body[0] = 0 // SecurityType 0 = connection failed / invalid
	binary.BigEndian.PutUint32(body[1:5], uint32(len(reason)))
	copy(body[5:], reason)
	return body
}

// sendRateLimitRejection completes the minimal RFC 6143 §7.1.1/§7.1.2 version exchange
// (server banner -> client ProtocolVersion -> SecurityType 0 + length-prefixed reason),
// then performs a graceful TCP half-close (CloseWrite + brief drain) so peers receive the
// rejection reason and clean EOF instead of TCP RST / ECONNRESET.
func (s *Server) sendRateLimitRejection(conn net.Conn, reason string) {
	select {
	case s.rejectSem <- struct{}{}:
	default:
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.rejectSem
		_ = conn.Close()
		return
	}
	s.conns[conn] = struct{}{}
	s.mu.Unlock()

	body := buildRFBRejectionBody(reason)
	s.wg.Add(1)
	go func(c net.Conn) {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
			_ = c.Close()
			<-s.rejectSem
		}()
		tcp, isTCP := c.(*net.TCPConn)
		if isTCP {
			_ = tcp.SetNoDelay(true)
		}
		overallDeadline := time.Now().Add(1200 * time.Millisecond)
		_ = c.SetDeadline(overallDeadline)

		// 1. Write 12-byte server ProtocolVersion banner.
		if _, err := c.Write([]byte(ProtocolVersion)); err != nil {
			return
		}

		// 2. Read client's 12-byte ProtocolVersion under a short capped deadline
		//    so silent scanners expire quickly without stalling rejectSem.
		readDL := time.Now().Add(400 * time.Millisecond)
		if readDL.After(overallDeadline) {
			readDL = overallDeadline
		}
		_ = c.SetReadDeadline(readDL)
		var clientVer [12]byte
		if _, err := io.ReadFull(c, clientVer[:]); err != nil {
			return
		}
		if !bytes.HasPrefix(clientVer[:], []byte("RFB ")) {
			return
		}

		// 3. Write SecurityType 0 + 4-byte BE reason length + reason string.
		_ = c.SetWriteDeadline(overallDeadline)
		if _, err := c.Write(body); err != nil {
			return
		}

		// 4. Graceful half-close and short drain to avoid RFC 1122 RST on unread data.
		if isTCP {
			_ = tcp.CloseWrite()
			drainDL := time.Now().Add(250 * time.Millisecond)
			if drainDL.After(overallDeadline) {
				drainDL = overallDeadline
			}
			_ = tcp.SetReadDeadline(drainDL)
			var drain [64]byte
			total := 0
			for total < len(drain) {
				n, err := tcp.Read(drain[total:])
				total += n
				if err != nil {
					break
				}
			}
		}
	}(conn)
}

type connSession struct {
	server    *Server
	conn      net.Conn
	r         *bufio.Reader
	writeMu   sync.Mutex
	inPreAuth bool

	stateMu            sync.RWMutex
	pf                 PixelFormat
	supportsZlib       bool
	supportsCopyRect   bool
	supportsDesktop    bool
	supportsExtDesktop bool
	fbWidth            int
	fbHeight           int
	fbOriginX          int
	fbOriginY          int
	fbCapWidth         int
	fbCapHeight        int

	fbuMu          sync.Mutex
	fbuPending     bool
	fbuIncremental bool
	fbuNotify      chan struct{}

	ctx      context.Context
	cancel   context.CancelFunc
	writerWG sync.WaitGroup

	// Owned exclusively by frameWriterLoop (single goroutine).
	zlibBuf   bytes.Buffer
	zlibW     *zlib.Writer
	lastFrame *capture.Frame
	pacer     *capture.AdaptivePacer

	injector *input.Injector
}

func (s *Server) serveConn(conn net.Conn, rlKey string) {
	preAuthHeld := true
	releasePreAuth := func() {
		if preAuthHeld {
			preAuthHeld = false
			s.rateLimiter.ReleasePreAuth(rlKey)
		}
	}
	defer releasePreAuth()

	sess := &connSession{
		server:    s,
		conn:      conn,
		r:         bufio.NewReaderSize(conn, 64*1024),
		inPreAuth: true,
		pf:        PixelFormatBGRA32,
		pacer:     capture.NewAdaptivePacer(15, 30, 1_600_000),
		injector:  input.NewInjector(s.cfg.InputBackend),
	}
	// Guarantee zero stuck modifiers or mouse buttons on disconnect / read error / timeout.
	defer sess.injector.FlushAll()

	zw, err := zlib.NewWriterLevel(&sess.zlibBuf, s.cfg.ZlibLevel)
	if err != nil {
		return
	}
	sess.zlibW = zw
	defer func() { _ = zw.Close() }()

	if err := sess.handshake(rlKey, releasePreAuth); err != nil {
		return
	}
	sess.loop()
}

func (sess *connSession) writeAll(b []byte) error {
	sess.writeMu.Lock()
	defer sess.writeMu.Unlock()
	if !sess.inPreAuth {
		_ = sess.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	}
	_, err := sess.conn.Write(b)
	return err
}

func (sess *connSession) sendAuthFailure(reason string) {
	msg := make([]byte, 8+len(reason))
	binary.BigEndian.PutUint32(msg[0:4], 1) // SecurityResult = Failed
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(reason)))
	copy(msg[8:], reason)
	_ = sess.writeAll(msg)
}

func (sess *connSession) handshake(rlKey string, releasePreAuth func()) error {
	// Strict total pre-auth read/write deadline (default 10s), cleared after VNC Auth succeeds.
	_ = sess.conn.SetDeadline(time.Now().Add(sess.server.rateLimiter.PreAuthDeadline()))

	// 1. ProtocolVersion
	if err := sess.writeAll([]byte(ProtocolVersion)); err != nil {
		return err
	}
	clientVer := make([]byte, 12)
	if _, err := io.ReadFull(sess.r, clientVer); err != nil {
		return err
	}
	if !bytes.HasPrefix(clientVer, []byte("RFB 003.")) {
		return errors.New("rfb: unsupported protocol version")
	}

	// 2. Security Types: strictly ONLY SecurityType 2 (VNC Auth)
	if err := sess.writeAll([]byte{1, SecurityTypeVNCAuth}); err != nil {
		return err
	}
	chosen, err := sess.r.ReadByte()
	if err != nil {
		return err
	}
	if chosen != SecurityTypeVNCAuth {
		sess.sendAuthFailure("Only VNC Authentication (type 2) is permitted")
		return errors.New("rfb: unsupported security type selected")
	}

	// 3. VNC Auth Challenge-Response (RFC 6143 §7.2.2)
	challenge, err := NewVNCChallenge()
	if err != nil {
		return err
	}
	if err := sess.writeAll(challenge); err != nil {
		return err
	}
	resp := make([]byte, 16)
	if _, err := io.ReadFull(sess.r, resp); err != nil {
		return err
	}
	if !VerifyVNCAuth(challenge, resp, sess.server.cfg.Secret) {
		locked, count := sess.server.rateLimiter.RecordAuthFailure(rlKey)
		sess.server.logf("rfb: auth_failed peer=%s key=%s failures=%d locked=%v",
			displayPeerIP(sess.conn.RemoteAddr()), rlKey, count, locked)
		sess.sendAuthFailure("Authentication failed")
		return errors.New("rfb: authentication failed")
	}

	// VNC Auth succeeded: reset failure bucket, release pre-auth concurrency slot, clear pre-auth deadline.
	sess.server.rateLimiter.RecordAuthSuccess(rlKey)
	releasePreAuth()
	sess.writeMu.Lock()
	sess.inPreAuth = false
	_ = sess.conn.SetDeadline(time.Time{})
	sess.writeMu.Unlock()
	sess.server.logf("rfb: authenticated peer=%s key=%s", displayPeerIP(sess.conn.RemoteAddr()), rlKey)

	// SecurityResult = OK (0)
	if err := sess.writeAll([]byte{0, 0, 0, 0}); err != nil {
		return err
	}

	// 4. ClientInit (1 byte shared-flag)
	_ = sess.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := sess.r.ReadByte(); err != nil {
		return err
	}

	// 5. ServerInit
	w, h := sess.server.cfg.Capturer.Size()
	if w <= 0 || h <= 0 {
		w, h = 1280, 720
	}
	sess.stateMu.Lock()
	sess.fbWidth, sess.fbHeight = w, h
	sess.fbCapWidth, sess.fbCapHeight = w, h
	sess.stateMu.Unlock()
	name := sess.server.cfg.DesktopName
	pfBytes := PixelFormatBGRA32.Marshal()
	initMsg := make([]byte, 24+len(name))
	binary.BigEndian.PutUint16(initMsg[0:2], uint16(w))
	binary.BigEndian.PutUint16(initMsg[2:4], uint16(h))
	copy(initMsg[4:20], pfBytes[:])
	binary.BigEndian.PutUint32(initMsg[20:24], uint32(len(name)))
	copy(initMsg[24:], name)
	return sess.writeAll(initMsg)
}

func (sess *connSession) enqueueFBURequest(incremental bool) {
	sess.fbuMu.Lock()
	if !sess.fbuPending {
		sess.fbuPending = true
		sess.fbuIncremental = incremental
	} else if !incremental {
		// Preserve non-incremental full-frame requests if one arrives while pending.
		sess.fbuIncremental = false
	}
	notify := sess.fbuNotify
	sess.fbuMu.Unlock()

	if notify != nil {
		select {
		case notify <- struct{}{}:
		default:
		}
	}
}

func (sess *connSession) dequeueFBURequest() (incremental bool, ok bool) {
	sess.fbuMu.Lock()
	defer sess.fbuMu.Unlock()
	if !sess.fbuPending {
		return false, false
	}
	inc := sess.fbuIncremental
	sess.fbuPending = false
	sess.fbuIncremental = true
	return inc, true
}

func (sess *connSession) frameWriterLoop() {
	defer sess.writerWG.Done()
	for {
		select {
		case <-sess.ctx.Done():
			return
		case <-sess.fbuNotify:
		}
		for {
			if sess.ctx.Err() != nil {
				return
			}
			inc, ok := sess.dequeueFBURequest()
			if !ok {
				break
			}
			if err := sess.handleFramebufferUpdateRequest(inc); err != nil {
				if sess.ctx.Err() == nil {
					sess.cancel()
					_ = sess.conn.Close()
				}
				return
			}
		}
	}
}

func (sess *connSession) loop() {
	sess.ctx, sess.cancel = context.WithCancel(context.Background())
	sess.fbuNotify = make(chan struct{}, 1)
	sess.writerWG.Add(1)
	go sess.frameWriterLoop()
	defer func() {
		sess.cancel()
		_ = sess.conn.Close()
		sess.writerWG.Wait()
	}()

	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(sess.server.cfg.ReadTimeout))
		msgType, err := sess.r.ReadByte()
		if err != nil {
			// On timeout or EOF, flush held keys/buttons via defer in serveConn.
			return
		}

		switch msgType {
		case ClientMsgSetPixelFormat:
			var buf [19]byte // 3 padding + 16 pixelFormat
			if _, err := io.ReadFull(sess.r, buf[:]); err != nil {
				return
			}
			pf, err := UnmarshalPixelFormat(buf[3:19])
			if err != nil {
				return
			}
			sess.stateMu.Lock()
			sess.pf = pf
			sess.stateMu.Unlock()

		case ClientMsgSetEncodings:
			var hdr [3]byte // 1 padding + 2 count
			if _, err := io.ReadFull(sess.r, hdr[:]); err != nil {
				return
			}
			count := int(binary.BigEndian.Uint16(hdr[1:3]))
			if count > 256 {
				return
			}
			raw := make([]byte, count*4)
			if _, err := io.ReadFull(sess.r, raw); err != nil {
				return
			}
			var z, cr, ds, eds bool
			for i := 0; i < count; i++ {
				enc := int32(binary.BigEndian.Uint32(raw[i*4 : i*4+4]))
				switch enc {
				case EncodingZlib:
					z = true
				case EncodingCopyRect:
					cr = true
				case EncodingDesktopSize:
					ds = true
				case EncodingExtendedDesktopSize:
					eds = true
				}
			}
			sess.stateMu.Lock()
			sess.supportsZlib = z
			sess.supportsCopyRect = cr
			sess.supportsDesktop = ds
			sess.supportsExtDesktop = eds
			sess.stateMu.Unlock()

		case ClientMsgFramebufferUpdateRequest:
			var req [9]byte // incremental(1), x(2), y(2), w(2), h(2)
			if _, err := io.ReadFull(sess.r, req[:]); err != nil {
				return
			}
			incremental := req[0] != 0
			sess.enqueueFBURequest(incremental)

		case ClientMsgKeyEvent:
			var ev [7]byte // down(1), pad(2), keysym(4)
			if _, err := io.ReadFull(sess.r, ev[:]); err != nil {
				return
			}
			down := ev[0] != 0
			sym := binary.BigEndian.Uint32(ev[3:7])
			sess.injector.KeyEvent(down, sym)

		case ClientMsgPointerEvent:
			var ev [5]byte // mask(1), x(2), y(2)
			if _, err := io.ReadFull(sess.r, ev[:]); err != nil {
				return
			}
			mask := ev[0]
			x := binary.BigEndian.Uint16(ev[1:3])
			y := binary.BigEndian.Uint16(ev[3:5])
			sess.stateMu.RLock()
			fbW, fbH := sess.fbWidth, sess.fbHeight
			ox, oy := sess.fbOriginX, sess.fbOriginY
			capW, capH := sess.fbCapWidth, sess.fbCapHeight
			sess.stateMu.RUnlock()
			sess.injector.PointerEventInRect(mask, x, y, fbW, fbH, ox, oy, capW, capH)

		case ClientMsgClientCutText:
			var hdr [7]byte // pad(3), len(4)
			if _, err := io.ReadFull(sess.r, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint32(hdr[3:7]))
			if n < 0 || n > 2*1024*1024 {
				return
			}
			textBytes := make([]byte, n)
			if _, err := io.ReadFull(sess.r, textBytes); err != nil {
				return
			}
			if sess.server.cfg.OnClientCutText != nil {
				sess.server.cfg.OnClientCutText(string(textBytes))
			}

		default:
			return
		}
	}
}

func (sess *connSession) handleFramebufferUpdateRequest(incremental bool) error {
	sess.stateMu.RLock()
	pf := sess.pf
	supportsZlib := sess.supportsZlib
	supportsCopyRect := sess.supportsCopyRect
	supportsDesktop := sess.supportsDesktop
	supportsExtDesktop := sess.supportsExtDesktop
	curW := sess.fbWidth
	curH := sess.fbHeight
	sess.stateMu.RUnlock()

	frame, err := sess.server.cfg.Capturer.Capture()
	if err != nil || frame == nil {
		return err
	}
	if sess.ctx != nil && sess.ctx.Err() != nil {
		return sess.ctx.Err()
	}

	updateFrameGeom := func(f *capture.Frame) {
		capW := f.DesktopW
		if capW <= 0 {
			capW = f.Width
		}
		capH := f.DesktopH
		if capH <= 0 {
			capH = f.Height
		}
		sess.stateMu.Lock()
		sess.fbWidth = f.Width
		sess.fbHeight = f.Height
		sess.fbOriginX = f.OriginX
		sess.fbOriginY = f.OriginY
		sess.fbCapWidth = capW
		sess.fbCapHeight = capH
		sess.stateMu.Unlock()
	}

	var out bytes.Buffer
	var rectCount uint16

	// Handle resolution changes via ExtendedDesktopSize (-308) or DesktopSize (-223)
	resized := frame.Width != curW || frame.Height != curH
	updateFrameGeom(frame)
	if resized {
		sess.lastFrame = nil
		if supportsExtDesktop {
			var rh [12]byte
			// x=0 (server initiated), y=0 (no error)
			binary.BigEndian.PutUint16(rh[4:6], uint16(frame.Width))
			binary.BigEndian.PutUint16(rh[6:8], uint16(frame.Height))
			encExt := EncodingExtendedDesktopSize
			binary.BigEndian.PutUint32(rh[8:12], uint32(encExt))
			out.Write(rh[:])
			// 1 screen record (4B header + 16B screen)
			var scr [20]byte
			scr[0] = 1                               // number-of-screens
			binary.BigEndian.PutUint32(scr[4:8], 1)  // screen id
			binary.BigEndian.PutUint16(scr[8:10], 0)
			binary.BigEndian.PutUint16(scr[10:12], 0)
			binary.BigEndian.PutUint16(scr[12:14], uint16(frame.Width))
			binary.BigEndian.PutUint16(scr[14:16], uint16(frame.Height))
			out.Write(scr[:])
			rectCount++
		} else if supportsDesktop {
			var rh [12]byte
			binary.BigEndian.PutUint16(rh[4:6], uint16(frame.Width))
			binary.BigEndian.PutUint16(rh[6:8], uint16(frame.Height))
			encDS := EncodingDesktopSize
			binary.BigEndian.PutUint32(rh[8:12], uint32(encDS))
			out.Write(rh[:])
			rectCount++
		}
	}

	var dirty []capture.Rect
	var copyOp *copyRectOp
	if !incremental || sess.lastFrame == nil {
		dirty = []capture.Rect{{X: 0, Y: 0, W: frame.Width, H: frame.Height}}
	} else {
		if supportsCopyRect {
			if op, remainder := detectVerticalScrollCopyRect(sess.lastFrame, frame); op != nil {
				copyOp = op
				dirty = remainder
			}
		}
		if copyOp == nil {
			dirty = capture.DiffFrames(sess.lastFrame, frame, 64)
		}
		if len(dirty) == 0 && copyOp == nil && !resized {
			// Pace idle polls gently without spamming empty updates; cancel cleanly on disconnect.
			timer := time.NewTimer(sess.pacer.FrameInterval())
			if sess.ctx != nil {
				select {
				case <-sess.ctx.Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					return sess.ctx.Err()
				case <-timer.C:
				}
			} else {
				<-timer.C
			}
			frame2, err2 := sess.server.cfg.Capturer.Capture()
			if err2 == nil && frame2 != nil && frame2.Width == frame.Width && frame2.Height == frame.Height {
				frame = frame2
				updateFrameGeom(frame)
				dirty = capture.DiffFrames(sess.lastFrame, frame, 64)
			}
		}
	}

	if copyOp != nil {
		var rh [16]byte
		binary.BigEndian.PutUint16(rh[0:2], uint16(copyOp.dstX))
		binary.BigEndian.PutUint16(rh[2:4], uint16(copyOp.dstY))
		binary.BigEndian.PutUint16(rh[4:6], uint16(copyOp.w))
		binary.BigEndian.PutUint16(rh[6:8], uint16(copyOp.h))
		binary.BigEndian.PutUint32(rh[8:12], uint32(EncodingCopyRect))
		binary.BigEndian.PutUint16(rh[12:14], uint16(copyOp.srcX))
		binary.BigEndian.PutUint16(rh[14:16], uint16(copyOp.srcY))
		out.Write(rh[:])
		rectCount++
	}

	for _, r := range dirty {
		rawPixels := sess.convertPixels(frame.ExtractRect(r), pf)
		if supportsZlib {
			sess.zlibBuf.Reset()
			if _, err := sess.zlibW.Write(rawPixels); err != nil {
				return err
			}
			if err := sess.zlibW.Flush(); err != nil {
				return err
			}
			compressed := sess.zlibBuf.Bytes()
			var rh [16]byte
			binary.BigEndian.PutUint16(rh[0:2], uint16(r.X))
			binary.BigEndian.PutUint16(rh[2:4], uint16(r.Y))
			binary.BigEndian.PutUint16(rh[4:6], uint16(r.W))
			binary.BigEndian.PutUint16(rh[6:8], uint16(r.H))
			binary.BigEndian.PutUint32(rh[8:12], uint32(EncodingZlib))
			binary.BigEndian.PutUint32(rh[12:16], uint32(len(compressed)))
			out.Write(rh[:])
			out.Write(compressed)
		} else {
			var rh [12]byte
			binary.BigEndian.PutUint16(rh[0:2], uint16(r.X))
			binary.BigEndian.PutUint16(rh[2:4], uint16(r.Y))
			binary.BigEndian.PutUint16(rh[4:6], uint16(r.W))
			binary.BigEndian.PutUint16(rh[6:8], uint16(r.H))
			binary.BigEndian.PutUint32(rh[8:12], uint32(EncodingRaw))
			out.Write(rh[:])
			out.Write(rawPixels)
		}
		rectCount++
	}

	var fbuHdr [4]byte
	fbuHdr[0] = ServerMsgFramebufferUpdate
	fbuHdr[1] = 0
	binary.BigEndian.PutUint16(fbuHdr[2:4], rectCount)

	packet := make([]byte, 4+out.Len())
	copy(packet[0:4], fbuHdr[:])
	copy(packet[4:], out.Bytes())

	sess.lastFrame = frame.Clone()
	sess.pacer.RecordSentBytes(len(packet))
	if sess.ctx != nil && sess.ctx.Err() != nil {
		return sess.ctx.Err()
	}
	return sess.writeAll(packet)
}

func (sess *connSession) convertPixels(bgra []byte, pf PixelFormat) []byte {
	if pf.isNativeBGRA32() {
		return bgra
	}
	bpp := int(pf.BitsPerPixel) / 8
	if bpp <= 0 {
		bpp = 4
	}
	pixelCount := len(bgra) / 4
	out := make([]byte, pixelCount*bpp)
	for i := 0; i < pixelCount; i++ {
		b := uint32(bgra[i*4+0])
		g := uint32(bgra[i*4+1])
		r := uint32(bgra[i*4+2])
		rVal := (r * uint32(pf.RedMax)) / 255
		gVal := (g * uint32(pf.GreenMax)) / 255
		bVal := (b * uint32(pf.BlueMax)) / 255
		val := (rVal << pf.RedShift) | (gVal << pf.GreenShift) | (bVal << pf.BlueShift)
		off := i * bpp
		switch bpp {
		case 4:
			if pf.BigEndianFlag != 0 {
				binary.BigEndian.PutUint32(out[off:off+4], val)
			} else {
				binary.LittleEndian.PutUint32(out[off:off+4], val)
			}
		case 2:
			if pf.BigEndianFlag != 0 {
				binary.BigEndian.PutUint16(out[off:off+2], uint16(val))
			} else {
				binary.LittleEndian.PutUint16(out[off:off+2], uint16(val))
			}
		case 1:
			out[off] = byte(val)
		}
	}
	return out
}

type copyRectOp struct {
	srcX, srcY int
	dstX, dstY int
	w, h       int
}

// detectVerticalScrollCopyRect detects clean full-width vertical scroll shifts (e.g. scrolling a browser/editor)
// and emits 1 CopyRect + 1 small exposed edge strip instead of re-encoding the whole screen.
func detectVerticalScrollCopyRect(prev, cur *capture.Frame) (*copyRectOp, []capture.Rect) {
	if prev == nil || cur == nil || prev.Width != cur.Width || prev.Height != cur.Height || cur.Height < 32 {
		return nil, nil
	}
	// Quick probe: compare middle row of cur against candidate vertical shifts in prev.
	rowBytes := cur.Width * 4
	midY := cur.Height / 2
	curMid := cur.Pixels[midY*cur.Stride : midY*cur.Stride+rowBytes]
	// If middle row didn't change, not a full-screen vertical scroll.
	prevMid := prev.Pixels[midY*prev.Stride : midY*prev.Stride+rowBytes]
	if bytes.Equal(curMid, prevMid) {
		return nil, nil
	}
	// Check non-trivial shifts up/down within 8..height/2
	maxShift := cur.Height / 2
	for _, dy := range []int{16, -16, 32, -32, 48, -48, 64, -64, 96, -96, 120, -120} {
		if absInt(dy) >= maxShift {
			continue
		}
		srcMidY := midY + dy
		if srcMidY < 0 || srcMidY >= prev.Height {
			continue
		}
		if !bytes.Equal(curMid, prev.Pixels[srcMidY*prev.Stride:srcMidY*prev.Stride+rowBytes]) {
			continue
		}
		// Verify full overlap matches
		copyH := cur.Height - absInt(dy)
		var srcY, dstY, dirtyY int
		if dy > 0 {
			// Content moved UP: cur[0..copyH) == prev[dy..height)
			srcY, dstY, dirtyY = dy, 0, copyH
		} else {
			// Content moved DOWN: cur[-dy..height) == prev[0..copyH)
			srcY, dstY, dirtyY = 0, -dy, 0
		}
		match := true
		for row := 0; row < copyH; row++ {
			pOff := (srcY + row) * prev.Stride
			cOff := (dstY + row) * cur.Stride
			if !bytes.Equal(prev.Pixels[pOff:pOff+rowBytes], cur.Pixels[cOff:cOff+rowBytes]) {
				match = false
				break
			}
		}
		if match {
			return &copyRectOp{
					srcX: 0, srcY: srcY,
					dstX: 0, dstY: dstY,
					w: cur.Width, h: copyH,
				}, []capture.Rect{{
					X: 0, Y: dirtyY, W: cur.Width, H: absInt(dy),
				}}
		}
	}
	return nil, nil
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
