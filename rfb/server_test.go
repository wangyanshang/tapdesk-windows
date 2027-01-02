package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"mactap-windows/capture"
	"mactap-windows/input"
)

func TestRFBAuthEncodingsResizeAndFlush(t *testing.T) {
	capStub := capture.NewStubCapturer(128, 96)
	recBackend := &input.RecordingBackend{}
	secret := "Xk92Pm4Q"

	srv, err := NewServer(Config{
		DesktopName:  "Win11-Test",
		Secret:       secret,
		Capturer:     capStub,
		InputBackend: recBackend,
		ReadTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	port, err := srv.StartWithFallback(0, 0)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	// 1. Verify SecurityType 2 ONLY and wrong password rejection
	badConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial badConn: %v", err)
	}
	ver := make([]byte, 12)
	if _, err := io.ReadFull(badConn, ver); err != nil || string(ver) != ProtocolVersion {
		t.Fatalf("version mismatch: %q err=%v", ver, err)
	}
	_, _ = badConn.Write([]byte(ProtocolVersion))
	secHdr := make([]byte, 2)
	if _, err := io.ReadFull(badConn, secHdr); err != nil || secHdr[0] != 1 || secHdr[1] != SecurityTypeVNCAuth {
		t.Fatalf("expected ONLY SecurityType 2, got %v err=%v", secHdr, err)
	}
	_, _ = badConn.Write([]byte{SecurityTypeVNCAuth})
	ch := make([]byte, 16)
	if _, err := io.ReadFull(badConn, ch); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	wrongResp, _ := VNCAuthEncrypt(ch, "WrongPwd")
	_, _ = badConn.Write(wrongResp)
	var statusBuf [4]byte
	if _, err := io.ReadFull(badConn, statusBuf[:]); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if binary.BigEndian.Uint32(statusBuf[:]) == 0 {
		t.Fatalf("expected auth failure for wrong password")
	}
	_ = badConn.Close()

	// 2. Full authenticated session testing Raw, Zlib (persistent z_stream), CopyRect, DesktopSize, ExtendedDesktopSize, and input flush
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial conn: %v", err)
	}
	_, _ = io.ReadFull(conn, ver)
	_, _ = conn.Write([]byte(ProtocolVersion))
	_, _ = io.ReadFull(conn, secHdr)
	_, _ = conn.Write([]byte{SecurityTypeVNCAuth})
	_, _ = io.ReadFull(conn, ch)
	goodResp, _ := VNCAuthEncrypt(ch, secret)
	_, _ = conn.Write(goodResp)
	_, _ = io.ReadFull(conn, statusBuf[:])
	if binary.BigEndian.Uint32(statusBuf[:]) != 0 {
		t.Fatalf("expected auth OK, got %d", binary.BigEndian.Uint32(statusBuf[:]))
	}

	// ClientInit (shared=1) + ServerInit
	_, _ = conn.Write([]byte{1})
	srvInit := make([]byte, 24)
	if _, err := io.ReadFull(conn, srvInit); err != nil {
		t.Fatalf("ServerInit: %v", err)
	}
	w := int(binary.BigEndian.Uint16(srvInit[0:2]))
	h := int(binary.BigEndian.Uint16(srvInit[2:4]))
	nameLen := int(binary.BigEndian.Uint32(srvInit[20:24]))
	nameBytes := make([]byte, nameLen)
	_, _ = io.ReadFull(conn, nameBytes)
	if w != 128 || h != 96 || string(nameBytes) != "Win11-Test" {
		t.Fatalf("unexpected ServerInit: %dx%d %q", w, h, nameBytes)
	}

	// SetPixelFormat BGRA32
	pfMsg := make([]byte, 20)
	pfMsg[0] = ClientMsgSetPixelFormat
	pfBytes := PixelFormatBGRA32.Marshal()
	copy(pfMsg[4:20], pfBytes[:])
	_, _ = conn.Write(pfMsg)

	// 2a. Test Raw encoding first (only Raw advertised)
	sendSetEncodings(conn, []int32{EncodingRaw})
	sendFBURequest(conn, false, 128, 96)
	rects := readFBU(t, conn, nil)
	if len(rects) != 1 || rects[0].enc != EncodingRaw || len(rects[0].data) != 128*96*4 {
		t.Fatalf("expected 1 Raw full rect, got %d enc=%d len=%d", len(rects), rects[0].enc, len(rects[0].data))
	}

	// 2b. Test persistent Zlib stream across 2 consecutive updates + DesktopSize (-223)
	sendSetEncodings(conn, []int32{EncodingZlib, EncodingCopyRect, EncodingRaw, EncodingDesktopSize})

	// Paint a small dirty region -> incremental Zlib update
	capStub.PaintRect(capture.Rect{X: 0, Y: 0, W: 32, H: 32}, 0x11, 0x22, 0x33)
	sendFBURequest(conn, true, 128, 96)

	var zPipeBuf bytes.Buffer
	rects = readFBU(t, conn, nil)
	if len(rects) == 0 || rects[0].enc != EncodingZlib {
		t.Fatalf("expected Zlib rect, got %+v", rects)
	}
	zPipeBuf.Write(rects[0].data)
	zr, err := zlib.NewReader(&zPipeBuf)
	if err != nil {
		t.Fatalf("zlib.NewReader: %v", err)
	}
	raw1 := make([]byte, rects[0].w*rects[0].h*4)
	if _, err := io.ReadFull(zr, raw1); err != nil {
		t.Fatalf("zlib decompress #1: %v", err)
	}
	if raw1[0] != 0x11 || raw1[1] != 0x22 || raw1[2] != 0x33 {
		t.Fatalf("unexpected decoded BGRA pixel: %x %x %x", raw1[0], raw1[1], raw1[2])
	}

	// Second Zlib update on the SAME persistent z_stream
	capStub.PaintRect(capture.Rect{X: 64, Y: 0, W: 32, H: 32}, 0x44, 0x55, 0x66)
	sendFBURequest(conn, true, 128, 96)
	rects2 := readFBU(t, conn, nil)
	if len(rects2) == 0 || rects2[0].enc != EncodingZlib {
		t.Fatalf("expected second Zlib rect, got %+v", rects2)
	}
	zPipeBuf.Write(rects2[0].data)
	raw2 := make([]byte, rects2[0].w*rects2[0].h*4)
	if _, err := io.ReadFull(zr, raw2); err != nil {
		t.Fatalf("zlib decompress #2 on persistent stream: %v", err)
	}
	if raw2[0] != 0x44 || raw2[1] != 0x55 || raw2[2] != 0x66 {
		t.Fatalf("unexpected decoded BGRA pixel #2: %x %x %x", raw2[0], raw2[1], raw2[2])
	}

	// 2c. Test CopyRect (1) vertical scroll by shifting frame up 16px
	curFrame, _ := capStub.Capture()
	scrolled := curFrame.Clone()
	rowBytes := scrolled.Width * 4
	copy(scrolled.Pixels[0:(scrolled.Height-16)*rowBytes], curFrame.Pixels[16*rowBytes:])
	for i := (scrolled.Height - 16) * rowBytes; i < len(scrolled.Pixels); i++ {
		scrolled.Pixels[i] = 0xAA
	}
	capStub.SetFrame(scrolled)
	sendFBURequest(conn, true, 128, 96)
	rectsCR := readFBU(t, conn, nil)
	if len(rectsCR) < 2 || rectsCR[0].enc != EncodingCopyRect {
		t.Fatalf("expected CopyRect + exposed strip, got %d rects first enc=%d", len(rectsCR), rectsCR[0].enc)
	}

	// 2d. Test DesktopSize (-223) resize
	capStub.SetFrame(capture.NewStubCapturer(160, 120).CaptureNoErr())
	sendFBURequest(conn, true, 128, 96)
	rectsResize := readFBU(t, conn, nil)
	if len(rectsResize) < 2 || rectsResize[0].enc != EncodingDesktopSize || rectsResize[0].w != 160 || rectsResize[0].h != 120 {
		t.Fatalf("expected DesktopSize (-223) 160x120, got %+v", rectsResize[0])
	}

	// 2e. Test ExtendedDesktopSize (-308) resize
	sendSetEncodings(conn, []int32{EncodingRaw, EncodingExtendedDesktopSize})
	capStub.SetFrame(capture.NewStubCapturer(200, 150).CaptureNoErr())
	sendFBURequest(conn, true, 160, 120)
	rectsExt := readFBU(t, conn, nil)
	if len(rectsExt) < 2 || rectsExt[0].enc != EncodingExtendedDesktopSize || rectsExt[0].w != 200 || rectsExt[0].h != 150 {
		t.Fatalf("expected ExtendedDesktopSize (-308) 200x150, got %+v", rectsExt[0])
	}

	// 2f. Send held Ctrl + Left mouse down, then abruptly close TCP -> verify server flushes held state!
	var keyDown [8]byte
	keyDown[0] = ClientMsgKeyEvent
	keyDown[1] = 1
	binary.BigEndian.PutUint32(keyDown[4:8], 0xFFE3) // Ctrl_L
	_, _ = conn.Write(keyDown[:])

	var ptrDown [6]byte
	ptrDown[0] = ClientMsgPointerEvent
	ptrDown[1] = input.ButtonLeft
	binary.BigEndian.PutUint16(ptrDown[2:4], 50)
	binary.BigEndian.PutUint16(ptrDown[4:6], 60)
	_, _ = conn.Write(ptrDown[:])

	time.Sleep(40 * time.Millisecond)
	_ = conn.Close()

	// Wait briefly for server goroutine defer FlushAll() to execute
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var sawCtrlUp, sawBtnUp bool
		for _, ev := range recBackend.Snapshot() {
			if ev.Kind == "vk" && ev.VK == input.VKLControl && !ev.Down {
				sawCtrlUp = true
			}
			if ev.Kind == "button" && ev.Button == input.ButtonLeft && !ev.Down {
				sawBtnUp = true
			}
		}
		if sawCtrlUp && sawBtnUp {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("server did not flush held modifier and mouse button on abrupt disconnect")
}

func TestRFBPortFallback(t *testing.T) {
	// Occupy an ephemeral port, then verify StartWithFallback picks the fallback port cleanly.
	occupy, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen occupy: %v", err)
	}
	defer occupy.Close()
	busyPort := uint16(occupy.Addr().(*net.TCPAddr).Port)

	// Find a free fallback port
	probe, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen probe: %v", err)
	}
	fallbackPort := uint16(probe.Addr().(*net.TCPAddr).Port)
	_ = probe.Close()

	srv, err := NewServer(Config{
		Secret:   "Test1234",
		Capturer: capture.NewStubCapturer(64, 64),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	bound, err := srv.StartWithFallback(busyPort, fallbackPort)
	if err != nil {
		t.Fatalf("StartWithFallback: %v", err)
	}
	defer srv.Close()
	if bound != fallbackPort {
		t.Fatalf("expected fallback port %d, got %d", fallbackPort, bound)
	}
}

type fakeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv6unspecified, Port: 5900}
}

func (l *pipeListener) dialFrom(remote *net.TCPAddr) net.Conn {
	client, server := net.Pipe()
	l.ch <- &fakeAddrConn{Conn: server, remote: remote}
	return client
}

func TestRFBServerGlobalIPv6AuthAndSlash64RateLimit(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	limiter := NewAuthRateLimiter(cfg)

	secret := "Xk92Pm4Q"
	srv, err := NewServer(Config{
		DesktopName: "Win11-IPv6",
		Secret:      secret,
		Capturer:    capture.NewStubCapturer(64, 64),
		AllowPeer:   IsAllowedRFBPeerAddr,
		RateLimiter: limiter,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ln := newPipeListener()
	srv.mu.Lock()
	srv.listener = ln
	srv.mu.Unlock()
	srv.wg.Add(1)
	go srv.acceptLoop(ln)
	defer srv.Close()

	// 1. Public IPv4 MUST be rejected immediately before any RFB banner bytes are sent.
	pubV4 := ln.dialFrom(tcpAddr("198.51.100.9", 45000))
	_ = pubV4.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 12)
	if n, err := pubV4.Read(buf); err == nil || n != 0 {
		t.Fatalf("public IPv4 should be closed immediately, got n=%d err=%v", n, err)
	}
	_ = pubV4.Close()

	// 2. Global unicast IPv6 (RFC 3849 2001:db8::1 inside 2000::/3) MUST succeed with valid VNC Auth.
	v6Good := ln.dialFrom(tcpAddr("2001:db8:cafe:1::1", 45001))
	_ = v6Good.SetDeadline(time.Now().Add(3 * time.Second))
	ver := make([]byte, 12)
	if _, err := io.ReadFull(v6Good, ver); err != nil || string(ver) != ProtocolVersion {
		t.Fatalf("IPv6 banner failed: %q err=%v", ver, err)
	}
	_, _ = v6Good.Write([]byte(ProtocolVersion))
	sec := make([]byte, 2)
	if _, err := io.ReadFull(v6Good, sec); err != nil || sec[0] != 1 || sec[1] != SecurityTypeVNCAuth {
		t.Fatalf("expected ONLY SecurityType 2 on IPv6, got %v err=%v", sec, err)
	}
	_, _ = v6Good.Write([]byte{SecurityTypeVNCAuth})
	ch := make([]byte, 16)
	if _, err := io.ReadFull(v6Good, ch); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	resp, _ := VNCAuthEncrypt(ch, secret)
	_, _ = v6Good.Write(resp)
	var status [4]byte
	if _, err := io.ReadFull(v6Good, status[:]); err != nil || binary.BigEndian.Uint32(status[:]) != 0 {
		t.Fatalf("expected VNC Auth OK over 2000::/3, status=%v err=%v", status, err)
	}
	// Pre-auth slot MUST have been released immediately after VNC Auth succeeded.
	if got := limiter.GlobalPreAuthCount(); got != 0 {
		t.Fatalf("expected GlobalPreAuthCount=0 after auth success, got %d", got)
	}
	_ = v6Good.Close()

	// 3. 5 wrong VNC Auth attempts rotating /128 inside 2001:db8:beef:9::/64 -> 6th attempt rejected pre-banner.
	for i := 1; i <= 5; i++ {
		c := ln.dialFrom(tcpAddr(fmt.Sprintf("2001:db8:beef:9::%x", i), 46000+i))
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, ver); err != nil {
			t.Fatalf("wrong attempt %d banner failed: %v", i, err)
		}
		_, _ = c.Write([]byte(ProtocolVersion))
		_, _ = io.ReadFull(c, sec)
		_, _ = c.Write([]byte{SecurityTypeVNCAuth})
		_, _ = io.ReadFull(c, ch)
		badResp, _ := VNCAuthEncrypt(ch, "WrongPwd")
		_, _ = c.Write(badResp)
		if _, err := io.ReadFull(c, status[:]); err != nil || binary.BigEndian.Uint32(status[:]) == 0 {
			t.Fatalf("wrong attempt %d should fail auth", i)
		}
		// Drain reason string and wait for server EOF so defer releasePreAuth() has completed deterministically.
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}

	// 6th attempt from another /128 in the same /64 MUST receive explicit RFB 3.8 SecurityType=0 rejection.
	lockedConn := ln.dialFrom(tcpAddr("2001:db8:beef:9::9999", 46099))
	reason := readRFBRejection(t, lockedConn)
	_ = lockedConn.Close()
	if !strings.Contains(reason, "Too many attempts; try again in 15m") {
		t.Fatalf("unexpected locked /64 rejection reason: %q", reason)
	}
}

func readRFBRejection(t *testing.T, conn net.Conn) string {
	t.Helper()
	return readRFBRejectionWithDelay(t, conn, 0)
}

func readRFBRejectionWithDelay(t *testing.T, conn net.Conn, postBannerDelay time.Duration) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	ver := make([]byte, len(ProtocolVersion))
	if _, err := io.ReadFull(conn, ver); err != nil {
		t.Fatalf("read RFB rejection banner (expected banner, not 0-byte EOF): %v", err)
	}
	if string(ver) != ProtocolVersion {
		t.Fatalf("RFB rejection banner = %q, want %q", ver, ProtocolVersion)
	}
	// RFC 6143 §7.1.1: client replies with its 12-byte ProtocolVersion before reading security types.
	if _, err := conn.Write([]byte(ProtocolVersion)); err != nil {
		t.Fatalf("write client RFB ProtocolVersion: %v", err)
	}
	if postBannerDelay > 0 {
		time.Sleep(postBannerDelay)
	}
	var secType [1]byte
	if _, err := io.ReadFull(conn, secType[:]); err != nil {
		t.Fatalf("read RFB rejection security type: %v", err)
	}
	if secType[0] != 0 {
		t.Fatalf("RFB rejection security type = %d, want 0", secType[0])
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("read RFB rejection reason length: %v", err)
	}
	reasonLen := binary.BigEndian.Uint32(lenBuf[:])
	if reasonLen == 0 || reasonLen > 512 {
		t.Fatalf("unexpected RFB rejection reason length: %d", reasonLen)
	}
	reason := make([]byte, reasonLen)
	if _, err := io.ReadFull(conn, reason); err != nil {
		t.Fatalf("read RFB rejection reason body: %v", err)
	}
	// Server must close cleanly with EOF (no TCP RST / ECONNRESET) right after the reason string.
	var tail [1]byte
	if n, err := conn.Read(tail[:]); err != io.EOF || n != 0 {
		t.Fatalf("expected clean EOF after rejection reason, got n=%d err=%v", n, err)
	}
	return string(reason)
}

func TestRFBServerRateLimitExplicitRejection(t *testing.T) {
	now := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	cfg.MaxPreAuthPerKey = 2
	cfg.PreAuthDeadline = 5 * time.Second
	limiter := NewAuthRateLimiter(cfg)

	secret := "Xk92Pm4Q"
	srv, err := NewServer(Config{
		DesktopName: "Win11-RateLimit",
		Secret:      secret,
		Capturer:    capture.NewStubCapturer(64, 64),
		AllowPeer:   IsAllowedRFBPeerAddr,
		RateLimiter: limiter,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln := newPipeListener()
	srv.mu.Lock()
	srv.listener = ln
	srv.mu.Unlock()
	srv.wg.Add(1)
	go srv.acceptLoop(ln)
	defer srv.Close()

	// 1. per_key_preauth_limit: hold 2 unauthenticated handshakes open, 3rd must get RFB 3.8 + sec=0 + reason.
	held := make([]net.Conn, 2)
	ver := make([]byte, len(ProtocolVersion))
	for i := range held {
		c := ln.dialFrom(tcpAddr("192.168.31.50", 52000+i))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, ver); err != nil || string(ver) != ProtocolVersion {
			t.Fatalf("held[%d] banner failed: %q err=%v", i, ver, err)
		}
		held[i] = c
	}

	overflow := ln.dialFrom(tcpAddr("192.168.31.50", 52099))
	overflowReason := readRFBRejection(t, overflow)
	_ = overflow.Close()
	if overflowReason != "Too many concurrent connection attempts; try again shortly" {
		t.Fatalf("unexpected per_key_preauth_limit reason: %q", overflowReason)
	}
	if strings.Contains(overflowReason, secret) {
		t.Fatalf("rejection reason leaked secret")
	}

	for _, c := range held {
		_ = c.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for limiter.GlobalPreAuthCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// 2. locked_out: record max auth failures, then verify minute-rounded rejection without secret leakage.
	key := RateLimitKey(tcpAddr("192.168.31.51", 53000))
	for i := 0; i < cfg.MaxAuthFailures; i++ {
		limiter.RecordAuthFailure(key)
	}
	now = now.Add(14*time.Minute + 20*time.Second) // 40s remaining -> rounds up to 1m
	locked := ln.dialFrom(tcpAddr("192.168.31.51", 53001))
	lockedReason := readRFBRejection(t, locked)
	_ = locked.Close()
	if lockedReason != "Too many attempts; try again in 1m" {
		t.Fatalf("unexpected locked_out reason: %q", lockedReason)
	}
	if strings.Contains(lockedReason, secret) {
		t.Fatalf("locked_out reason leaked secret")
	}
}

func TestRFBServerRateLimitRealTCPLoopback(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	cfg := DefaultRateLimitConfig()
	cfg.Now = func() time.Time { return now }
	cfg.MaxPreAuthPerKey = 2
	cfg.PreAuthDeadline = 5 * time.Second
	limiter := NewAuthRateLimiter(cfg)

	srv, err := NewServer(Config{
		DesktopName: "Win11-RealTCP-RateLimit",
		Secret:      "Xk92Pm4Q",
		Capturer:    capture.NewStubCapturer(64, 64),
		AllowPeer:   IsAllowedRFBPeerAddr,
		RateLimiter: limiter,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	port, err := srv.StartWithFallback(0, 0)
	if err != nil {
		t.Fatalf("StartWithFallback: %v", err)
	}
	defer srv.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// Sub-case A: per_key_preauth_limit over real loopback TCP (10 iterations with 5ms post-banner delay).
	held := make([]net.Conn, cfg.MaxPreAuthPerKey)
	ver := make([]byte, len(ProtocolVersion))
	for i := range held {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial held[%d]: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, ver); err != nil || string(ver) != ProtocolVersion {
			t.Fatalf("held[%d] banner failed: %q err=%v", i, ver, err)
		}
		held[i] = c
	}

	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("per_key iter %d dial: %v", i, err)
		}
		reason := readRFBRejectionWithDelay(t, c, 5*time.Millisecond)
		_ = c.Close()
		if reason != "Too many concurrent connection attempts; try again shortly" {
			t.Fatalf("per_key iter %d reason = %q", i, reason)
		}
	}

	for _, c := range held {
		_ = c.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for limiter.GlobalPreAuthCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := limiter.GlobalPreAuthCount(); got != 0 {
		t.Fatalf("expected GlobalPreAuthCount=0 after releasing held TCP conns, got %d", got)
	}

	// Sub-case B: locked_out over real loopback TCP (10 iterations with 5ms post-banner delay).
	key := RateLimitKey(tcpAddr("127.0.0.1", 0))
	for i := 0; i < cfg.MaxAuthFailures; i++ {
		limiter.RecordAuthFailure(key)
	}
	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("locked_out iter %d dial: %v", i, err)
		}
		reason := readRFBRejectionWithDelay(t, c, 5*time.Millisecond)
		_ = c.Close()
		if reason != "Too many attempts; try again in 15m" {
			t.Fatalf("locked_out iter %d reason = %q", i, reason)
		}
	}
}

func TestRFBServerRateLimitSilentPeerReleasesSlot(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	limiter := NewAuthRateLimiter(cfg)
	srv, err := NewServer(Config{
		DesktopName: "Win11-SilentPeer",
		Secret:      "Xk92Pm4Q",
		Capturer:    capture.NewStubCapturer(64, 64),
		AllowPeer:   IsAllowedRFBPeerAddr,
		RateLimiter: limiter,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	port, err := srv.StartWithFallback(0, 0)
	if err != nil {
		t.Fatalf("StartWithFallback: %v", err)
	}
	defer srv.Close()

	key := RateLimitKey(tcpAddr("127.0.0.1", 0))
	for i := 0; i < cfg.MaxAuthFailures; i++ {
		limiter.RecordAuthFailure(key)
	}

	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial silent peer: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	ver := make([]byte, len(ProtocolVersion))
	if _, err := io.ReadFull(c, ver); err != nil || string(ver) != ProtocolVersion {
		t.Fatalf("silent peer banner failed: %q err=%v", ver, err)
	}

	start := time.Now()
	var tail [1]byte
	if n, err := c.Read(tail[:]); err != io.EOF || n != 0 {
		t.Fatalf("expected clean EOF on silent peer timeout, got n=%d err=%v", n, err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("silent peer rejection took %v, want < 1s", elapsed)
	}

	deadline := time.Now().Add(250 * time.Millisecond)
	for len(srv.rejectSem) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(srv.rejectSem); got != 0 {
		t.Fatalf("expected rejectSem released (len=0), got %d", got)
	}
}

func TestRFBServerPreAuthDeadlineClearedAfterAuth(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.PreAuthDeadline = 80 * time.Millisecond
	limiter := NewAuthRateLimiter(cfg)

	secret := "Xk92Pm4Q"
	srv, err := NewServer(Config{
		DesktopName: "Win11-Deadline",
		Secret:      secret,
		Capturer:    capture.NewStubCapturer(64, 64),
		AllowPeer:   IsAllowedRFBPeerAddr,
		RateLimiter: limiter,
		ReadTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln := newPipeListener()
	srv.mu.Lock()
	srv.listener = ln
	srv.mu.Unlock()
	srv.wg.Add(1)
	go srv.acceptLoop(ln)
	defer srv.Close()

	// 1. Stalled pre-auth client MUST be disconnected when PreAuthDeadline expires, releasing slot.
	stalled := ln.dialFrom(tcpAddr("2001:db8:dead:1::1", 51000))
	ver := make([]byte, 12)
	if _, err := io.ReadFull(stalled, ver); err != nil {
		t.Fatalf("stalled banner: %v", err)
	}
	// Do not respond; wait for server pre-auth deadline to close the connection.
	_ = stalled.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(stalled); err != nil {
		t.Fatalf("expected clean EOF on pre-auth timeout, got %v", err)
	}
	_ = stalled.Close()
	if got := limiter.GlobalPreAuthCount(); got != 0 {
		t.Fatalf("expected GlobalPreAuthCount=0 after pre-auth timeout, got %d", got)
	}

	// 2. Authenticated client MUST survive longer than PreAuthDeadline (deadline cleared after VNC Auth).
	good := ln.dialFrom(tcpAddr("2001:db8:dead:2::1", 51001))
	defer good.Close()
	_ = good.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(good, ver); err != nil {
		t.Fatalf("good banner: %v", err)
	}
	_, _ = good.Write([]byte(ProtocolVersion))
	sec := make([]byte, 2)
	_, _ = io.ReadFull(good, sec)
	_, _ = good.Write([]byte{SecurityTypeVNCAuth})
	ch := make([]byte, 16)
	_, _ = io.ReadFull(good, ch)
	resp, _ := VNCAuthEncrypt(ch, secret)
	_, _ = good.Write(resp)
	var status [4]byte
	if _, err := io.ReadFull(good, status[:]); err != nil || binary.BigEndian.Uint32(status[:]) != 0 {
		t.Fatalf("auth failed: status=%v err=%v", status, err)
	}
	_, _ = good.Write([]byte{1}) // ClientInit
	srvInit := make([]byte, 24+len("Win11-Deadline"))
	if _, err := io.ReadFull(good, srvInit); err != nil {
		t.Fatalf("ServerInit: %v", err)
	}

	// Wait past PreAuthDeadline (80ms) -> session must still respond to FBU request!
	time.Sleep(150 * time.Millisecond)
	sendSetEncodings(good, []int32{EncodingRaw})
	sendFBURequest(good, false, 64, 64)
	rects := readFBU(t, good, nil)
	if len(rects) != 1 || rects[0].enc != EncodingRaw {
		t.Fatalf("session killed after PreAuthDeadline: rects=%+v", rects)
	}
}

type parsedRect struct {
	x, y, w, h int
	enc        int32
	data       []byte
}

func sendSetEncodings(conn net.Conn, encs []int32) {
	buf := make([]byte, 4+len(encs)*4)
	buf[0] = ClientMsgSetEncodings
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(buf[4+i*4:8+i*4], uint32(e))
	}
	_, _ = conn.Write(buf)
}

func sendFBURequest(conn net.Conn, inc bool, w, h uint16) {
	var buf [10]byte
	buf[0] = ClientMsgFramebufferUpdateRequest
	if inc {
		buf[1] = 1
	}
	binary.BigEndian.PutUint16(buf[6:8], w)
	binary.BigEndian.PutUint16(buf[8:10], h)
	_, _ = conn.Write(buf[:])
}

func readFBU(t *testing.T, conn net.Conn, _ io.Reader) []parsedRect {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read FBU header: %v", err)
	}
	if hdr[0] != ServerMsgFramebufferUpdate {
		t.Fatalf("unexpected server msg type %d", hdr[0])
	}
	count := int(binary.BigEndian.Uint16(hdr[2:4]))
	out := make([]parsedRect, 0, count)
	for i := 0; i < count; i++ {
		var rh [12]byte
		if _, err := io.ReadFull(conn, rh[:]); err != nil {
			t.Fatalf("read rect header: %v", err)
		}
		r := parsedRect{
			x:   int(binary.BigEndian.Uint16(rh[0:2])),
			y:   int(binary.BigEndian.Uint16(rh[2:4])),
			w:   int(binary.BigEndian.Uint16(rh[4:6])),
			h:   int(binary.BigEndian.Uint16(rh[6:8])),
			enc: int32(binary.BigEndian.Uint32(rh[8:12])),
		}
		switch r.enc {
		case EncodingRaw:
			r.data = make([]byte, r.w*r.h*4)
			if _, err := io.ReadFull(conn, r.data); err != nil {
				t.Fatalf("read Raw rect: %v", err)
			}
		case EncodingCopyRect:
			r.data = make([]byte, 4)
			if _, err := io.ReadFull(conn, r.data); err != nil {
				t.Fatalf("read CopyRect: %v", err)
			}
		case EncodingZlib:
			var lb [4]byte
			if _, err := io.ReadFull(conn, lb[:]); err != nil {
				t.Fatalf("read Zlib len: %v", err)
			}
			n := int(binary.BigEndian.Uint32(lb[:]))
			r.data = make([]byte, n)
			if _, err := io.ReadFull(conn, r.data); err != nil {
				t.Fatalf("read Zlib body: %v", err)
			}
		case EncodingDesktopSize:
			// no payload
		case EncodingExtendedDesktopSize:
			var extHdr [4]byte
			if _, err := io.ReadFull(conn, extHdr[:]); err != nil {
				t.Fatalf("read ExtDesktopSize hdr: %v", err)
			}
			numScreens := int(extHdr[0])
			r.data = make([]byte, numScreens*16)
			if _, err := io.ReadFull(conn, r.data); err != nil {
				t.Fatalf("read ExtDesktopSize screens: %v", err)
			}
		default:
			t.Fatalf("unexpected encoding %d", r.enc)
		}
		out = append(out, r)
	}
	return out
}

type slowCapturer struct {
	frame   *capture.Frame
	delay   time.Duration
	started chan struct{}
	once    sync.Once
	stopCh  chan struct{}
}

func (c *slowCapturer) Capture() (*capture.Frame, error) {
	c.once.Do(func() {
		close(c.started)
	})
	timer := time.NewTimer(c.delay)
	defer timer.Stop()
	select {
	case <-c.stopCh:
		return nil, io.EOF
	case <-timer.C:
		return c.frame.Clone(), nil
	}
}

func (c *slowCapturer) Size() (int, int) { return c.frame.Width, c.frame.Height }
func (c *slowCapturer) BackendName() string {
	return "slow-mock"
}
func (c *slowCapturer) Close() error {
	select {
	case <-c.stopCh:
	default:
		close(c.stopCh)
	}
	return nil
}

type timedButtonEvent struct {
	down bool
	at   time.Time
}

type timedInputBackend struct {
	btnCh chan timedButtonEvent
}

func (b *timedInputBackend) MoveMouseAbsolute(int, int, int, int) {}
func (b *timedInputBackend) MouseButton(button uint8, down bool) {
	if button == input.ButtonLeft {
		b.btnCh <- timedButtonEvent{down: down, at: time.Now()}
	}
}
func (b *timedInputBackend) MouseWheel(bool, int32)         {}
func (b *timedInputBackend) KeyVK(uint16, uint16, bool, bool) {}
func (b *timedInputBackend) KeyUnicode(rune, bool)            {}

func TestRFBFBUCoalescingPreservesNonIncremental(t *testing.T) {
	sess := &connSession{
		fbuNotify: make(chan struct{}, 1),
	}
	sess.enqueueFBURequest(true)
	sess.enqueueFBURequest(false)
	sess.enqueueFBURequest(true)

	inc, ok := sess.dequeueFBURequest()
	if !ok {
		t.Fatal("expected pending FBU request")
	}
	if inc {
		t.Fatal("expected coalesced request to preserve non-incremental (false)")
	}
	if _, ok := sess.dequeueFBURequest(); ok {
		t.Fatal("expected queue empty after dequeue")
	}
	sess.enqueueFBURequest(true)
	inc2, ok2 := sess.dequeueFBURequest()
	if !ok2 || !inc2 {
		t.Fatalf("expected subsequent incremental request (true), got ok=%v inc=%v", ok2, inc2)
	}
}

func TestRFBPointerNotStalledBySlowCapturer(t *testing.T) {
	slowCap := &slowCapturer{
		frame:   capture.NewStubCapturer(64, 64).CaptureNoErr(),
		delay:   200 * time.Millisecond,
		started: make(chan struct{}),
		stopCh:  make(chan struct{}),
	}
	defer slowCap.Close()

	timedBackend := &timedInputBackend{btnCh: make(chan timedButtonEvent, 8)}
	secret := "Xk92Pm4Q"
	srv, err := NewServer(Config{
		DesktopName:  "Win11-Decoupled",
		Secret:       secret,
		Capturer:     slowCap,
		InputBackend: timedBackend,
		ReadTimeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	port, err := srv.StartWithFallback(0, 0)
	if err != nil {
		t.Fatalf("StartWithFallback: %v", err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	ver := make([]byte, 12)
	if _, err := io.ReadFull(conn, ver); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	_, _ = conn.Write([]byte(ProtocolVersion))
	sec := make([]byte, 2)
	_, _ = io.ReadFull(conn, sec)
	_, _ = conn.Write([]byte{SecurityTypeVNCAuth})
	ch := make([]byte, 16)
	_, _ = io.ReadFull(conn, ch)
	goodResp, _ := VNCAuthEncrypt(ch, secret)
	_, _ = conn.Write(goodResp)
	var status [4]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil || binary.BigEndian.Uint32(status[:]) != 0 {
		t.Fatalf("auth failed: status=%v err=%v", status, err)
	}
	_, _ = conn.Write([]byte{1}) // ClientInit
	srvInit := make([]byte, 24+len("Win11-Decoupled"))
	if _, err := io.ReadFull(conn, srvInit); err != nil {
		t.Fatalf("ServerInit: %v", err)
	}

	sendSetEncodings(conn, []int32{EncodingRaw})
	sendFBURequest(conn, false, 64, 64)

	select {
	case <-slowCap.started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow capturer did not start")
	}

	// Send down -> 45ms -> up WHILE slowCapturer is blocked for 200ms.
	var ptrDown [6]byte
	ptrDown[0] = ClientMsgPointerEvent
	ptrDown[1] = input.ButtonLeft
	binary.BigEndian.PutUint16(ptrDown[2:4], 20)
	binary.BigEndian.PutUint16(ptrDown[4:6], 30)
	sendDownAt := time.Now()
	if _, err := conn.Write(ptrDown[:]); err != nil {
		t.Fatalf("write ptrDown: %v", err)
	}
	var evDown timedButtonEvent
	select {
	case evDown = <-timedBackend.btnCh:
	case <-time.After(150 * time.Millisecond):
		t.Fatal("pointer down stalled behind slow capturer")
	}
	if !evDown.down {
		t.Fatal("expected first event to be button down")
	}
	if lat := evDown.at.Sub(sendDownAt); lat >= 20*time.Millisecond {
		t.Fatalf("pointer down latency %v >= 20ms while capturer stalled", lat)
	}

	time.Sleep(45 * time.Millisecond)

	var ptrUp [6]byte
	ptrUp[0] = ClientMsgPointerEvent
	ptrUp[1] = 0
	binary.BigEndian.PutUint16(ptrUp[2:4], 20)
	binary.BigEndian.PutUint16(ptrUp[4:6], 30)
	sendUpAt := time.Now()
	if _, err := conn.Write(ptrUp[:]); err != nil {
		t.Fatalf("write ptrUp: %v", err)
	}
	var evUp timedButtonEvent
	select {
	case evUp = <-timedBackend.btnCh:
	case <-time.After(150 * time.Millisecond):
		t.Fatal("pointer up stalled behind slow capturer")
	}
	if evUp.down {
		t.Fatal("expected second event to be button up")
	}
	if lat := evUp.at.Sub(sendUpAt); lat >= 20*time.Millisecond {
		t.Fatalf("pointer up latency %v >= 20ms while capturer stalled", lat)
	}
	if hold := evUp.at.Sub(evDown.at); hold < 35*time.Millisecond {
		t.Fatalf("click hold collapsed to %v, want >= 35ms", hold)
	}

	// Ensure the in-flight framebuffer update still completes cleanly.
	rects := readFBU(t, conn, nil)
	if len(rects) != 1 || rects[0].enc != EncodingRaw {
		t.Fatalf("expected Raw full frame after slow capture, got %+v", rects)
	}
}
