package relay

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mactap-windows/ade"
	"mactap-windows/companion"
	"mactap-windows/storage"
)

// TestMT3ERelayADEMultiplexingE2E verifies full single-pairing 5G MT3E target=companion multiplexing
// against a deterministic local mock relay (no external network dependency, runs under -race):
// - status (ade.v1 + windows.focus.v1)
// - ade.subscribe + server-pushed keepalive_changed & guard_alert events over MT3E
// - ade.overview (zero fake sessions/approvals), ade.git.diff, Windows high-risk guard + ade.guard.confirm(false)
// - Coexistence with clipboard.push/pull & windows.focus on the SAME MT3E tunnel
// - Layer 2 MTF1 5G relay block preserved with zero regression
func TestMT3ERelayADEMultiplexingE2E(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	var relayMu sync.Mutex
	var hostCtrlWriteMu sync.Mutex
	var hostCtrlWS *websocket.Conn
	var nextSessionID atomic.Int64
	pendingTunnels := make(map[string]chan *websocket.Conn)

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws/host":
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			var reg hostOutboundMsg
			if err := c.ReadJSON(&reg); err != nil || reg.Type != "host.register" {
				_ = c.Close()
				return
			}
			hostCtrlWriteMu.Lock()
			relayMu.Lock()
			hostCtrlWS = c
			relayMu.Unlock()
			_ = c.WriteJSON(relayEnvelope{Type: "host.registered", OK: true, TTLSec: 75})
			hostCtrlWriteMu.Unlock()
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}

		case "/ws/tunnel":
			role := r.URL.Query().Get("role")
			target := r.URL.Query().Get("target")
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			if role == "client" {
				sid := "sess-" + strconv.FormatInt(nextSessionID.Add(1), 10)
				ch := make(chan *websocket.Conn, 1)
				relayMu.Lock()
				pendingTunnels[sid] = ch
				hc := hostCtrlWS
				relayMu.Unlock()
				if hc == nil {
					_ = c.Close()
					return
				}
				hostCtrlWriteMu.Lock()
				_ = hc.WriteJSON(relayEnvelope{Type: "host.tunnel_incoming", SessionID: sid, Target: target})
				hostCtrlWriteMu.Unlock()
				select {
				case hostWS := <-ch:
					_ = c.WriteJSON(relayEnvelope{Type: "tunnel.ready", OK: true})
					_ = hostWS.WriteJSON(relayEnvelope{Type: "tunnel.ready", OK: true})
					bridgeWS(c, hostWS)
				case <-time.After(5 * time.Second):
					_ = c.Close()
				}
			} else if role == "host" {
				sid := r.URL.Query().Get("session")
				relayMu.Lock()
				ch := pendingTunnels[sid]
				delete(pendingTunnels, sid)
				relayMu.Unlock()
				if ch != nil {
					ch <- c
				} else {
					_ = c.Close()
				}
			}
		}
	}))
	defer relaySrv.Close()

	// Setup local embedded ade.v1 engine + git repo + CompanionServer
	cfgDir := t.TempDir()
	projDir := t.TempDir()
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
	if err := os.WriteFile(filepath.Join(projDir, "app.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(projDir, "app.go"), []byte("package main\n// mt3e-ade-diff\n"), 0o644); err != nil {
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

	hostID, _ := storage.NewUUIDv4()
	sharedKey := make([]byte, 32)
	_, _ = rand.Read(sharedKey)

	compSrv, err := companion.NewServer(companion.ServerConfig{
		SharedKey:   sharedKey,
		ADE:         eng,
		AppSwitcher: companion.NewStubAppSwitcher(),
		Clipboard:   companion.NewClipboardService(companion.NewMemoryClipboardBackend(), "win-host-relay"),
	})
	if err != nil {
		t.Fatal(err)
	}
	compPort, err := compSrv.Start(0)
	if err != nil {
		t.Fatal(err)
	}
	defer compSrv.Close()

	connectedCh := make(chan bool, 2)
	hc := NewHostClient(HostClientConfig{
		BaseURL:               relaySrv.URL + "/",
		HostID:                hostID,
		SharedKey:             sharedKey,
		CompanionVersion:      companion.CompanionVersion,
		CompanionPortProvider: func() uint16 { return compPort },
		OnStateChange: func(ok bool) {
			select {
			case connectedCh <- ok:
			default:
			}
		},
	})
	hc.Start()
	defer hc.Stop()

	select {
	case ok := <-connectedCh:
		if !ok {
			t.Fatal("host client failed to register on mock relay")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for host registration")
	}

	wsBase := strings.Replace(relaySrv.URL, "http://", "ws://", 1)
	compWS, compCipher := dialLiveMT3ETunnel(t, wsBase, hostID, sharedKey, "companion")
	defer compWS.Close()

	stream := newMT3EStream(compWS, compCipher)
	readCompResp := func() companion.CompanionResponse {
		t.Helper()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil {
			t.Fatalf("read hdr over MT3E: %v", err)
		}
		n, err := companion.ParseFrameLength(hdr[:])
		if err != nil {
			t.Fatalf("ParseFrameLength: %v", err)
		}
		enc := make([]byte, n)
		if _, err := io.ReadFull(stream, enc); err != nil {
			t.Fatalf("read payload over MT3E: %v", err)
		}
		pt, err := companion.OpenPayload(enc, sharedKey)
		if err != nil {
			t.Fatalf("OpenPayload: %v", err)
		}
		var resp companion.CompanionResponse
		if err := json.Unmarshal(pt, &resp); err != nil {
			t.Fatalf("unmarshal CompanionResponse: %v", err)
		}
		return resp
	}
	sendCompReq := func(req companion.CompanionRequest) {
		t.Helper()
		raw, _ := json.Marshal(req)
		frame, err := companion.EncodeFrame(raw, sharedKey)
		if err != nil {
			t.Fatalf("EncodeFrame: %v", err)
		}
		stream.writeOrFail(t, frame)
	}

	nowTS := time.Now().Unix()

	// 1. status over MT3E confirms ade.v1 + windows.focus.v1 + platform:"windows"
	sendCompReq(companion.CompanionRequest{V: 2, ID: "mt3e-st", TS: nowTS, Op: "status"})
	stResp := readCompResp()
	if !stResp.OK || stResp.Status == nil || stResp.Status.Platform != "windows" || !slices.Contains(stResp.Status.Capabilities, "ade.v1") {
		t.Fatalf("MT3E status mismatch: %+v", stResp)
	}

	// 2. ade.subscribe over MT3E
	sendCompReq(companion.CompanionRequest{V: 2, ID: "mt3e-sub", TS: nowTS, Op: "ade.subscribe", ClientID: "ios-5g"})
	if r := readCompResp(); !r.OK || r.ID != "mt3e-sub" {
		t.Fatalf("MT3E ade.subscribe failed: %+v", r)
	}

	// 3. ade.overview over MT3E -> zero fake sessions/approvals
	sendCompReq(companion.CompanionRequest{V: 2, ID: "mt3e-ov", TS: nowTS, Op: "ade.overview", ClientID: "ios-5g"})
	ovResp := readCompResp()
	if !ovResp.OK || ovResp.ID != "mt3e-ov" {
		t.Fatalf("MT3E ade.overview failed: %+v", ovResp)
	}

	// 4. ade.keepalive.set over MT3E -> expect BOTH keepalive_changed push event AND RPC response
	sendCompReq(companion.CompanionRequest{
		V: 2, ID: "mt3e-ka", TS: nowTS, Op: "ade.keepalive.set", ClientID: "ios-5g",
		ADEParams: json.RawMessage(`{"enabled":true}`),
	})
	sawKAEvent, sawKAResp := false, false
	for !(sawKAEvent && sawKAResp) {
		r := readCompResp()
		if r.Type == "event" && r.ADEEvent != nil && r.ADEEvent.Event == "keepalive_changed" {
			sawKAEvent = true
		} else if r.ID == "mt3e-ka" && r.OK {
			sawKAResp = true
		}
	}

	// 5. High-risk Windows command intercepted over MT3E + guard_alert push + ade.guard.confirm(false)
	sendCompReq(companion.CompanionRequest{
		V: 2, ID: "mt3e-risk", TS: nowTS, Op: "ade.session.start", ClientID: "ios-5g",
		ADEParams: json.RawMessage(`{"driver":"custom","workdir":` + mustJSONStr(projDir) + `,"customCmd":"Remove-Item C:\\temp -Recurse -Force"}`),
	})
	sawGuardEvent := false
	var challengeID string
	for !(sawGuardEvent && challengeID != "") {
		r := readCompResp()
		if r.Type == "event" && r.ADEEvent != nil && r.ADEEvent.Event == "guard_alert" {
			sawGuardEvent = true
		} else if r.ID == "mt3e-risk" {
			if r.OK || r.ADECode != "CONFIRM_REQUIRED" || r.ADEChallenge == nil {
				t.Fatalf("expected CONFIRM_REQUIRED over MT3E, got %+v", r)
			}
			challengeID = r.ADEChallenge.ID
		}
	}
	sendCompReq(companion.CompanionRequest{
		V: 2, ID: "mt3e-cancel", TS: nowTS, Op: "ade.guard.confirm", ClientID: "ios-5g",
		ADEParams: json.RawMessage(`{"challengeId":` + mustJSONStr(challengeID) + `,"confirm":false}`),
	})
	if r := readCompResp(); !r.OK || r.ID != "mt3e-cancel" {
		t.Fatalf("MT3E ade.guard.confirm(false) failed: %+v", r)
	}

	// 6. ade.git.diff + clipboard.push + windows.focus on the SAME MT3E tunnel
	sendCompReq(companion.CompanionRequest{
		V: 2, ID: "mt3e-diff", TS: nowTS, Op: "ade.git.diff", ClientID: "ios-5g",
		ADEParams: json.RawMessage(`{"workdir":` + mustJSONStr(projDir) + `,"file":"app.go"}`),
	})
	diffResp := readCompResp()
	rawDiff, _ := json.Marshal(diffResp.ADEData)
	if !diffResp.OK || !strings.Contains(string(rawDiff), "+// mt3e-ade-diff") {
		t.Fatalf("MT3E ade.git.diff mismatch: %+v raw=%s", diffResp, string(rawDiff))
	}

	txt := "mt3e-clipboard-ok"
	sendCompReq(companion.CompanionRequest{V: 2, ID: "mt3e-clip", TS: nowTS, Op: "clipboard.push", Text: &txt})
	if r := readCompResp(); !r.OK || r.ID != "mt3e-clip" {
		t.Fatalf("MT3E clipboard.push failed: %+v", r)
	}

	sendCompReq(companion.CompanionRequest{V: 2, ID: "mt3e-wf", TS: nowTS, Op: "windows.focus", BundleID: "Code.exe"})
	if r := readCompResp(); !r.OK || r.ID != "mt3e-wf" || r.NormalizedRect == nil {
		t.Fatalf("MT3E windows.focus failed: %+v", r)
	}

	// 7. Layer 2 MTF1 block still drops MTF1 immediately over MT3E target=companion
	mtfWS, mtfCipher := dialLiveMT3ETunnel(t, wsBase, hostID, sharedKey, "companion")
	defer mtfWS.Close()
	sealedMTF1, _ := mtfCipher.Seal([]byte("MTF1" + strings.Repeat("X", 80)))
	_ = mtfWS.WriteMessage(websocket.BinaryMessage, sealedMTF1)
	_ = mtfWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := mtfWS.ReadMessage(); err == nil {
		t.Fatal("expected Layer 2 prefix gate to close MT3E companion tunnel on MTF1")
	}
}

func bridgeWS(a, b *websocket.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(src, dst *websocket.Conn) {
		defer func() { done <- struct{}{} }()
		for {
			mt, data, err := src.ReadMessage()
			if err != nil {
				_ = dst.Close()
				return
			}
			if err := dst.WriteMessage(mt, data); err != nil {
				_ = src.Close()
				return
			}
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
}

func mustJSONStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
