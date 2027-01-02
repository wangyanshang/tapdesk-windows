package companion

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"mactap-windows/ade"
)

func TestCompanionServerADEMultiplexingPushConcurrencyAndWindowsFocus(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	cfgDir := t.TempDir()
	projDir := t.TempDir()

	// Real git repo for ade.git.diff over :5910
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", projDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Tester")
	if err := os.WriteFile(filepath.Join(projDir, "README.md"), []byte("hello v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(projDir, "README.md"), []byte("hello v1\nhello windows ade.v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := ade.LoadOrInitStore(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddAllowedWorkdir(projDir); err != nil {
		t.Fatal(err)
	}

	eng, err := ade.NewEngine(ade.EngineOptions{
		Store:          store,
		ClaudeDriver:   ade.NewClaudeDriver("/nonexistent/claude", nil),
		CodexDriver:    ade.NewCodexDriver("/nonexistent/codex", nil),
		OpenCodeDriver: ade.NewOpenCodeDriver("/nonexistent/opencode", nil),
		OrcaDriver:     ade.NewOrcaDriver("/nonexistent/orca", nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	srv, err := NewServer(ServerConfig{
		SharedKey:                 key,
		ADE:                       eng,
		AppSwitcher:               NewStubAppSwitcher(),
		Clipboard:                 NewClipboardService(NewMemoryClipboardBackend(), "win-host-ade"),
		FileTransfer:              NewFileTransferService(filepath.Join(t.TempDir(), "TapDesk")),
		AllowLoopbackFileForTests: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	port, err := srv.Start(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// 1. Verify status advertises ade.v1 + windows.focus.v1 and version 1.1.4
	nowTS := time.Now().Unix()
	stResp := sendControlReq(t, addr, key, CompanionRequest{V: 2, ID: "st-ade-1", TS: nowTS, Op: "status"})
	if !stResp.OK || stResp.Status == nil {
		t.Fatalf("status failed: %+v", stResp)
	}
	if !slices.Contains(stResp.Status.Capabilities, "ade.v1") || !slices.Contains(stResp.Status.Capabilities, "windows.focus.v1") {
		t.Fatalf("missing ade.v1 / windows.focus.v1 capabilities: %v", stResp.Status.Capabilities)
	}

	// 2. Verify Scheme C windows.focus (valid, invalid param, missing target)
	wfBad := sendControlReq(t, addr, key, CompanionRequest{V: 2, ID: "wf-bad", TS: nowTS, Op: "windows.focus"})
	if wfBad.OK || wfBad.ErrorCode != "INVALID_PARAM" {
		t.Fatalf("expected INVALID_PARAM, got %+v", wfBad)
	}
	wfMiss := sendControlReq(t, addr, key, CompanionRequest{V: 2, ID: "wf-miss", TS: nowTS, Op: "windows.focus", BundleID: "nonexistent.exe"})
	if wfMiss.OK || wfMiss.ErrorCode != "WINDOW_NOT_FOUND" {
		t.Fatalf("expected WINDOW_NOT_FOUND, got %+v", wfMiss)
	}
	wfOK := sendControlReq(t, addr, key, CompanionRequest{V: 2, ID: "wf-ok", TS: nowTS, Op: "windows.focus", BundleID: "Code.exe"})
	if !wfOK.OK || wfOK.WindowID == nil || wfOK.NormalizedRect == nil || wfOK.NormalizedRect.Width <= 0 {
		t.Fatalf("windows.focus failed: %+v", wfOK)
	}

	// 3. Persistent subscribed connection: interleave RPCs + unsolicited push events concurrently
	subConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer subConn.Close()

	// Separate unsubscribed connection must NEVER receive push frames
	unsubConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unsubConn.Close()

	var writeMu sync.Mutex
	sendOnConn := func(c net.Conn, req CompanionRequest) {
		t.Helper()
		raw, _ := json.Marshal(req)
		frame, err := EncodeFrame(raw, key)
		if err != nil {
			t.Fatalf("EncodeFrame: %v", err)
		}
		writeMu.Lock()
		_, err = c.Write(frame)
		writeMu.Unlock()
		if err != nil {
			t.Fatalf("conn write: %v", err)
		}
	}
	readOne := func(c net.Conn) (CompanionResponse, error) {
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return CompanionResponse{}, err
		}
		n, err := ParseFrameLength(hdr[:])
		if err != nil {
			return CompanionResponse{}, err
		}
		enc := make([]byte, n)
		if _, err := io.ReadFull(c, enc); err != nil {
			return CompanionResponse{}, err
		}
		pt, err := OpenPayload(enc, key)
		if err != nil {
			return CompanionResponse{}, err
		}
		var resp CompanionResponse
		if err := json.Unmarshal(pt, &resp); err != nil {
			return CompanionResponse{}, err
		}
		return resp, nil
	}

	// Subscribe on subConn
	sendOnConn(subConn, CompanionRequest{V: 2, ID: "sub-1", TS: nowTS, Op: "ade.subscribe", ClientID: "ios-sub"})
	subResp, err := readOne(subConn)
	if err != nil || !subResp.OK || subResp.ID != "sub-1" {
		t.Fatalf("ade.subscribe failed: %+v err=%v", subResp, err)
	}

	// Reader goroutine on subConn collects RPC responses by ID and server-pushed events
	rpcCh := make(map[string]chan CompanionResponse)
	var rpcMu sync.Mutex
	registerRPC := func(id string) chan CompanionResponse {
		ch := make(chan CompanionResponse, 1)
		rpcMu.Lock()
		rpcCh[id] = ch
		rpcMu.Unlock()
		return ch
	}
	eventCh := make(chan ade.EventPayload, 64)
	readErrCh := make(chan error, 1)
	go func() {
		for {
			resp, err := readOne(subConn)
			if err != nil {
				readErrCh <- err
				return
			}
			if resp.Type == "event" && resp.ADEEvent != nil {
				eventCh <- *resp.ADEEvent
				continue
			}
			rpcMu.Lock()
			ch := rpcCh[resp.ID]
			rpcMu.Unlock()
			if ch != nil {
				ch <- resp
			}
		}
	}()

	// Trigger push events + concurrent interleaved RPCs (clipboard, ade.overview, ade.git.diff, ade.keepalive.set, MTF1)
	var wg sync.WaitGroup
	// Concurrent keepalive toggles trigger keepalive_changed push events while RPCs flow
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("ka-%d", i)
		ch := registerRPC(id)
		enabled := i%2 == 0
		sendOnConn(subConn, CompanionRequest{
			V: 2, ID: id, TS: nowTS, Op: "ade.keepalive.set", ClientID: "ios-sub",
			ADEParams: json.RawMessage(fmt.Sprintf(`{"enabled":%v}`, enabled)),
		})
		wg.Add(1)
		go func(rid string, rch chan CompanionResponse) {
			defer wg.Done()
			select {
			case r := <-rch:
				if !r.OK || r.ID != rid {
					t.Errorf("keepalive RPC %s mismatch: %+v", rid, r)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("timeout waiting for %s", rid)
			}
		}(id, ch)
	}

	// Concurrent clipboard push + ade.git.diff + high-risk guard challenge on same subscribed connection
	clipText := "concurrent-ade-clipboard"
	clipCh := registerRPC("clip-1")
	sendOnConn(subConn, CompanionRequest{V: 2, ID: "clip-1", TS: nowTS, Op: "clipboard.push", Text: &clipText})

	diffCh := registerRPC("diff-1")
	sendOnConn(subConn, CompanionRequest{
		V: 2, ID: "diff-1", TS: nowTS, Op: "ade.git.diff", ClientID: "ios-sub",
		ADEParams: json.RawMessage(fmt.Sprintf(`{"workdir":%q,"file":"README.md"}`, projDir)),
	})

	riskCh := registerRPC("risk-1")
	sendOnConn(subConn, CompanionRequest{
		V: 2, ID: "risk-1", TS: nowTS, Op: "ade.session.start", ClientID: "ios-sub",
		ADEParams: json.RawMessage(fmt.Sprintf(`{"driver":"custom","workdir":%q,"customCmd":"rd /s /q C:\\temp"}`, projDir)),
	})

	// Coexisting MTF1 file upload on another connection at the exact same time
	wg.Add(1)
	go func() {
		defer wg.Done()
		saved := runMTF1UploadFile(t, addr, key, "tx-coexist-1", "coexist.txt", []byte("hello-mtf1-coexist"))
		if saved != "coexist.txt" {
			t.Errorf("expected coexist.txt, got %q", saved)
		}
	}()

	// Assert responses
	if r := <-clipCh; !r.OK || r.ID != "clip-1" {
		t.Fatalf("clipboard.push failed: %+v", r)
	}
	if r := <-diffCh; !r.OK || r.ID != "diff-1" {
		t.Fatalf("ade.git.diff failed: %+v", r)
	} else {
		raw, _ := json.Marshal(r.ADEData)
		if !strings.Contains(string(raw), "+hello windows ade.v1") {
			t.Fatalf("expected git diff content, got %s", string(raw))
		}
	}
	riskResp := <-riskCh
	if riskResp.OK || riskResp.ADECode != "CONFIRM_REQUIRED" || riskResp.ADEChallenge == nil {
		t.Fatalf("expected CONFIRM_REQUIRED for rd /s /q, got %+v", riskResp)
	}

	// Cancel challenge cleanly
	cancelCh := registerRPC("cancel-1")
	sendOnConn(subConn, CompanionRequest{
		V: 2, ID: "cancel-1", TS: nowTS, Op: "ade.guard.confirm", ClientID: "ios-sub",
		ADEParams: json.RawMessage(fmt.Sprintf(`{"challengeId":%q,"confirm":false}`, riskResp.ADEChallenge.ID)),
	})
	if r := <-cancelCh; !r.OK {
		t.Fatalf("ade.guard.confirm(false) failed: %+v", r)
	}
	wg.Wait()

	// Verify subConn received push events (keepalive_changed and guard_alert)
	sawKeepalive := false
	sawGuard := false
	drainDeadline := time.After(2 * time.Second)
	for !(sawKeepalive && sawGuard) {
		select {
		case ev := <-eventCh:
			if ev.Event == "keepalive_changed" {
				sawKeepalive = true
			}
			if ev.Event == "guard_alert" {
				sawGuard = true
			}
		case <-drainDeadline:
			t.Fatalf("missing push events: keepalive=%v guard=%v", sawKeepalive, sawGuard)
		}
	}

	// Verify unsubscribed connection received ZERO push frames (ping replies directly with ping response, not event)
	sendOnConn(unsubConn, CompanionRequest{V: 2, ID: "unsub-ping", TS: nowTS, Op: "ping"})
	unsubResp, err := readOne(unsubConn)
	if err != nil || !unsubResp.OK || unsubResp.ID != "unsub-ping" || unsubResp.Type == "event" {
		t.Fatalf("unsubscribed conn should receive only its ping reply, got %+v err=%v", unsubResp, err)
	}

	// 4. Verify HELPER_DISABLED when ADE engine is nil
	noADESrv, err := NewServer(ServerConfig{SharedKey: key})
	if err != nil {
		t.Fatal(err)
	}
	noADEPort, err := noADESrv.Start(0)
	if err != nil {
		t.Fatal(err)
	}
	defer noADESrv.Close()
	noADEAddr := fmt.Sprintf("127.0.0.1:%d", noADEPort)

	stNoADE := sendControlReq(t, noADEAddr, key, CompanionRequest{V: 2, ID: "st-no-ade", TS: nowTS, Op: "status"})
	if slices.Contains(stNoADE.Status.Capabilities, "ade.v1") {
		t.Fatalf("expected ade.v1 omitted when ADE engine is nil: %v", stNoADE.Status.Capabilities)
	}
	ovNoADE := sendControlReq(t, noADEAddr, key, CompanionRequest{V: 2, ID: "ov-no-ade", TS: nowTS, Op: "ade.overview"})
	if ovNoADE.OK || ovNoADE.ADECode != "HELPER_DISABLED" {
		t.Fatalf("expected HELPER_DISABLED when ADE engine is nil, got %+v", ovNoADE)
	}
}

// TestBroadcastADEEventStalledSubscriberDoesNotBlockHealthySubscriber verifies that
// BroadcastADEEvent uses a bounded async queue per subscriber so one stalled reader never causes
// a 15-second head-of-line stall for BroadcastADEEvent or healthy subscribers.
func TestBroadcastADEEventStalledSubscriberDoesNotBlockHealthySubscriber(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	srv, err := NewServer(ServerConfig{SharedKey: key})
	if err != nil {
		t.Fatal(err)
	}
	port, err := srv.Start(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	dialAndSub := func(id string) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(CompanionRequest{V: 2, ID: id, TS: time.Now().Unix(), Op: "ade.subscribe"})
		frame, _ := EncodeFrame(raw, key)
		if _, err := c.Write(frame); err != nil {
			t.Fatal(err)
		}
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			t.Fatal(err)
		}
		n, _ := ParseFrameLength(hdr[:])
		enc := make([]byte, n)
		if _, err := io.ReadFull(c, enc); err != nil {
			t.Fatal(err)
		}
		return c
	}

	stalledConn := dialAndSub("sub-stalled")
	defer stalledConn.Close()
	if tcp, ok := stalledConn.(*net.TCPConn); ok {
		_ = tcp.SetReadBuffer(4096)
	}
	healthyConn := dialAndSub("sub-healthy")
	defer healthyConn.Close()

	// Healthy reader continuously drains events and signals when it sees the marker event.
	gotMarker := make(chan struct{}, 1)
	readErrCh := make(chan error, 1)
	go func() {
		for {
			_ = healthyConn.SetReadDeadline(time.Now().Add(4 * time.Second))
			var hdr [4]byte
			if _, err := io.ReadFull(healthyConn, hdr[:]); err != nil {
				readErrCh <- err
				return
			}
			n, err := ParseFrameLength(hdr[:])
			if err != nil {
				readErrCh <- err
				return
			}
			enc := make([]byte, n)
			if _, err := io.ReadFull(healthyConn, enc); err != nil {
				readErrCh <- err
				return
			}
			pt, err := OpenPayload(enc, key)
			if err != nil {
				readErrCh <- err
				return
			}
			var resp CompanionResponse
			if json.Unmarshal(pt, &resp) == nil && resp.Type == "event" && resp.ADEEvent != nil && resp.ADEEvent.Event == "keepalive_changed" {
				select {
				case gotMarker <- struct{}{}:
				default:
				}
				return
			}
		}
	}()

	// Flood 300 large log_append frames (exceeding adeEventQueueSize=128) while stalledConn never reads.
	// With the two-lane priority queue, droppable log_append overflows never evict healthyConn and
	// keepalive_changed is delivered immediately via the dedicated critical lane.
	bigChunk := strings.Repeat("X", 4096)
	start := time.Now()
	for i := 0; i < 300; i++ {
		srv.BroadcastADEEvent(ade.EventPayload{
			Event:   "log_append",
			Payload: bigChunk,
			TS:      time.Now().UTC().Format(time.RFC3339),
		})
	}
	srv.BroadcastADEEvent(ade.EventPayload{
		Event: "keepalive_changed",
		TS:    time.Now().UTC().Format(time.RFC3339),
	})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("BroadcastADEEvent blocked for %v due to stalled subscriber (expected non-blocking async enqueue)", elapsed)
	}

	select {
	case <-gotMarker:
	case err := <-readErrCh:
		t.Fatalf("healthy subscriber read error before receiving keepalive_changed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("healthy subscriber did not receive keepalive_changed while another subscriber was stalled")
	}
}
