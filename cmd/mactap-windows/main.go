package main

import (
	"context"
	"encoding/base64"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"mactap-windows/ade"
	"mactap-windows/capture"
	"mactap-windows/companion"
	"mactap-windows/input"
	"mactap-windows/mdns"
	"mactap-windows/pairing"
	"mactap-windows/relay"
	"mactap-windows/rfb"
	"mactap-windows/storage"
	"mactap-windows/ui"
)

func main() {
	minimized := flag.Bool("minimized", false, "Start minimized in the Windows system tray")
	headless := flag.Bool("headless", false, "Run without GUI (for automated smoke checks)")
	waitPID := flag.Int("wait-pid", 0, "Wait up to 10s for parent process exit before binding ports")
	flag.Parse()

	diagLog := companion.SetupDefaultDiagnosticLog()
	defer diagLog.Close()

	if *waitPID > 0 {
		waitForParentProcess(*waitPID, 10*time.Second)
	}

	capture.EnablePerMonitorDPIAwareness()

	store, err := storage.NewDefaultStore()
	if err != nil {
		log.Fatalf("storage init failed: %v", err)
	}
	state, _, err := store.LoadOrCreate()
	if err != nil {
		log.Fatalf("state load failed: %v", err)
	}
	sharedKey, err := state.SharedKey()
	if err != nil {
		log.Fatalf("invalid sharedKey: %v", err)
	}

	capturer, err := capture.NewPlatformCapturer()
	if err != nil {
		log.Fatalf("capture init failed: %v", err)
	}
	defer capturer.Close()

	inputBackend := input.NewPlatformBackend()
	clipBackend := companion.NewPlatformClipboardBackend()
	clipSvc := companion.NewClipboardService(clipBackend, state.HostID)
	fileSvc := companion.NewFileTransferService("")
	appSvc := companion.NewPlatformAppSwitcher()
	powerSvc := companion.NewPlatformPowerController()
	if closer, ok := powerSvc.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	if state.PreventSleep {
		_ = powerSvc.SetAwake(true)
	}

	// Embedded pure-Go ade.v1 Agent Cockpit engine (in-process, zero helper binary, zero extra TCP port)
	adeEngine, adeErr := ade.NewEngine(ade.EngineOptions{})
	if adeErr != nil {
		log.Printf("ade.v1 engine init warning (continuing without Agent Cockpit): %v", adeErr)
	} else {
		defer adeEngine.Close()
	}

	var agentMu sync.RWMutex
	agentReady := adeEngine != nil
	var detectedCLICount int
	var detectedCLIs []string
	getAgentStatus := func() (bool, int, []string) {
		agentMu.RLock()
		defer agentMu.RUnlock()
		cp := make([]string, len(detectedCLIs))
		copy(cp, detectedCLIs)
		return agentReady, detectedCLICount, cp
	}
	refreshAgentSummary := func() {
		if adeEngine == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		rdy, cnt, names := adeEngine.SummarySnapshot(ctx)
		agentMu.Lock()
		agentReady = rdy
		detectedCLICount = cnt
		detectedCLIs = names
		agentMu.Unlock()
	}

	netSnap := companion.InspectNetwork()
	var netMu sync.RWMutex
	cachedNet := netSnap
	getNetSnap := func() companion.NetworkSnapshot {
		netMu.RLock()
		defer netMu.RUnlock()
		return cachedNet
	}
	var autoStartMu sync.RWMutex
	cachedStartAtLogin := ui.IsStartAtLoginEnabled()
	getStartAtLogin := func() bool {
		autoStartMu.RLock()
		defer autoStartMu.RUnlock()
		return cachedStartAtLogin
	}
	setStartAtLogin := func(v bool) {
		autoStartMu.Lock()
		cachedStartAtLogin = v
		autoStartMu.Unlock()
	}

	// 1. Start built-in RFB 3.8 server (SecurityType 2 ONLY, :5900 with fallback :5901).
	// Allows private/LAN/Tailscale/loopback plus global unicast IPv6 (2000::/3) protected by
	// mandatory VNC Auth and per-IP (/64 for IPv6) brute-force rate limiting.
	rfbSrv, err := rfb.NewServer(rfb.Config{
		DesktopName:  netSnap.HostName,
		Secret:       state.RFBSecret,
		Capturer:     capturer,
		InputBackend: inputBackend,
		AllowPeer:    rfb.IsAllowedRFBPeerAddr,
		Logf:         log.Printf,
		OnClientCutText: func(text string) {
			_, _ = clipSvc.WriteRemoteText(text, "", "")
		},
	})
	if err != nil {
		log.Fatalf("rfb init failed: %v", err)
	}
	rfbPort, err := rfbSrv.StartWithFallback(state.RFBPort, storage.FallbackRFBPort)
	if err != nil {
		log.Fatalf("rfb listen failed: %v", err)
	}
	defer rfbSrv.Close()

	// 2. Pairing manager (MTP2 6-digit code with 10s grace, single-use, 5-wrong 60s cooldown)
	pairMgr := pairing.NewManager()

	var relayMu sync.RWMutex
	var relayConnected bool
	effectiveRelayURL, relayFromEnv := storage.ResolveEffectiveRelayURL(state.RelayURL)
	getRelayConnected := func() bool {
		relayMu.RLock()
		defer relayMu.RUnlock()
		return relayConnected
	}
	getRelayURL := func() (string, bool) {
		relayMu.RLock()
		defer relayMu.RUnlock()
		return effectiveRelayURL, relayFromEnv
	}

	buildBundle := func() pairing.PairingBundle {
		ns := companion.InspectNetwork()
		rURL, _ := getRelayURL()
		return pairing.PairingBundle{
			V:             pairing.ProtocolVersionV2,
			Platform:      pairing.PlatformWindows,
			HostID:        state.HostID,
			HostName:      ns.HostName,
			SharedKey:     base64.StdEncoding.EncodeToString(sharedKey),
			LANHosts:      ns.LANHosts,
			TailscaleIP:   ns.TailscaleIP,
			IPv6Hosts:     ns.IPv6Hosts,
			RelayURL:      rURL,
			CompanionPort: state.CompanionPort,
			RFBPort:       rfbPort,
			RFBSecret:     state.RFBSecret,
			MacUser:       ns.Username,
		}
	}

	handleMTP2 := func(req pairing.PairingCodeRequest, _ string) pairing.PairingCodeResponse {
		return pairMgr.HandlePairingRequest(req, buildBundle)
	}

	// 3. Companion server (:5910, multiplexed with embedded ade.v1 & windows.focus)
	compSrv, err := companion.NewServer(companion.ServerConfig{
		SharedKey:            sharedKey,
		Clipboard:            clipSvc,
		FileTransfer:         fileSvc,
		AppSwitcher:          appSvc,
		Power:                powerSvc,
		ADE:                  adeEngine,
		HandlePairingRequest: handleMTP2,
		StatusProvider: func() companion.CompanionStatus {
			ns := companion.InspectNetwork()
			pct, plugged, chg := powerSvc.BatteryInfo()
			uipi := companion.BuildUIPIStatus(input.RecentInputBlocked(inputBackend, input.DefaultBlockedInputRecentWindow))
			return companion.CompanionStatus{
				Platform:             pairing.PlatformWindows,
				HostID:               state.HostID,
				HostName:             ns.HostName,
				Model:                "Windows PC",
				MacOSVersion:         companion.PlatformOSVersion(),
				Username:             ns.Username,
				ScreenSharingEnabled: true,
				VNCPort:              rfbPort,
				RFBPort:              rfbPort,
				CompanionPort:        state.CompanionPort,
				TailscaleConnected:   ns.TailscaleIP != "",
				TailscaleIP:          ns.TailscaleIP,
				LANIP:                ns.LANIP,
				LANHosts:             ns.LANHosts,
				IPv6Hosts:            ns.IPv6Hosts,
				RelayConnected:       getRelayConnected(),
				RelayURL:             func() string { u, _ := getRelayURL(); return u }(),
				AwakeLocked:          powerSvc.IsAwakeLocked(),
				BatteryPercent:       pct,
				IsPluggedIn:          plugged,
				IsCharging:           chg,
				CompanionVersion:     companion.CompanionVersion,
				Version:              companion.CompanionVersion,
				Capabilities:         companion.Capabilities(adeEngine != nil),
				IsElevated:           uipi.IsElevated,
				ForegroundElevated:   uipi.ForegroundElevated,
				UIPIBlocked:          uipi.UIPIBlocked,
			}
		},
	})
	if err != nil {
		log.Fatalf("companion init failed: %v", err)
	}
	compPort, err := compSrv.Start(state.CompanionPort)
	if err != nil {
		log.Fatalf("companion listen failed: %v", err)
	}
	defer compSrv.Close()
	state.CompanionPort = compPort

	// 4. Relay host client (unified Global Edge default, TAPDESK_RELAY_URL env override, or custom UI URL)
	var uiCtrlMu sync.RWMutex
	var uiCtrl ui.Controller
	notifyUI := func() {
		uiCtrlMu.RLock()
		c := uiCtrl
		uiCtrlMu.RUnlock()
		if c != nil {
			c.NotifyUpdate()
		}
	}
	initRelayURL, _ := getRelayURL()
	relayClient := relay.NewHostClient(relay.HostClientConfig{
		BaseURL:               initRelayURL,
		HostID:                state.HostID,
		SharedKey:             sharedKey,
		CompanionVersion:      companion.CompanionVersion,
		SlotHashesProvider:    pairMgr.CurrentSlotHashes,
		IPv6Provider:          func() []string { return companion.InspectNetwork().IPv6Hosts },
		RFBPortProvider:       func() uint16 { return rfbPort },
		CompanionPortProvider: func() uint16 { return compPort },
		HandlePairingRequest:  handleMTP2,
		Logf:                  log.Printf,
		OnStateChange: func(connected bool) {
			relayMu.Lock()
			relayConnected = connected
			relayMu.Unlock()
			log.Printf("relay: connected=%v", connected)
			notifyUI()
		},
	})
	relayClient.Start()
	defer relayClient.Stop()

	// 5. Pure-Go mDNS responder (_mactap._tcp.local., pl=windows)
	var lanIPs []net.IP
	for _, s := range netSnap.LANHosts {
		if ip := net.ParseIP(s); ip != nil {
			lanIPs = append(lanIPs, ip)
		}
	}
	mdnsResp := mdns.NewResponder(mdns.TXTRecord{
		Version:        pairing.ProtocolVersionV2,
		HostID:         state.HostID,
		Name:           netSnap.HostName,
		CompanionPort:  compPort,
		RFBPort:        rfbPort,
		TailscaleIP:    netSnap.TailscaleIP,
		LANIP:          netSnap.LANIP,
		LocalHost:      mdns.SanitizedLocalHost(netSnap.HostName),
		PairingEnabled: true,
		Platform:       pairing.PlatformWindows,
	}, lanIPs)
	_ = mdnsResp.Start()
	defer mdnsResp.Stop()

	// Background ticker for pairing code auto-rotation + async relay slot sync
	stopTick := make(chan struct{})
	defer close(stopTick)
	slotSyncCh := make(chan struct{}, 1)
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		var lastSlots pairing.SlotHashes
		syncSlots := func(force bool) {
			slots := pairMgr.CurrentSlotHashes()
			if force || slots != lastSlots {
				lastSlots = slots
				_ = relayClient.UpdateCodeSlots(slots)
			}
		}
		for {
			select {
			case <-stopTick:
				return
			case <-slotSyncCh:
				syncSlots(true)
			case <-ticker.C:
				pairMgr.Tick(false)
				syncSlots(false)
			}
		}
	}()

	// Background refresh for network interfaces and Start-at-Login registry state
	// so UI snapshot reads and Win32 WM_PAINT never perform synchronous I/O.
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopTick:
				return
			case <-t.C:
				nextNet := companion.InspectNetwork()
				nextAuto := ui.IsStartAtLoginEnabled()
				changed := false

				netMu.Lock()
				if !networkSnapshotsEqual(cachedNet, nextNet) {
					cachedNet = nextNet
					changed = true
				}
				netMu.Unlock()

				autoStartMu.Lock()
				if cachedStartAtLogin != nextAuto {
					cachedStartAtLogin = nextAuto
					changed = true
				}
				autoStartMu.Unlock()

				if changed {
					notifyUI()
				}
			}
		}
	}()

	// Async CLI detection refresh so Win32 WM_PAINT never blocks on subprocess checks.
	if adeEngine != nil {
		go func() {
			refreshAgentSummary()
			notifyUI()
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stopTick:
					return
				case <-t.C:
					refreshAgentSummary()
					notifyUI()
				}
			}
		}()
	}

	log.Printf("TapDesk Windows v%s ready (rfb=:%d companion=:%d lan=%s ade=%v capture=%s relay=%s)",
		companion.CompanionVersion, rfbPort, compPort, netSnap.LANIP, adeEngine != nil, capturer.BackendName(), initRelayURL)

	if *headless {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		return
	}

	// 6. Native Win32 system tray + DPI-aware Pairing Card window
	ctrl := ui.NewPlatformController(ui.Callbacks{
		GetSnapshot: func() ui.StateSnapshot {
			ns := getNetSnap()
			curRelayURL, fromEnv := getRelayURL()
			uri, _ := pairing.URIPayload{
				HostID:        state.HostID,
				Name:          ns.HostName,
				LANHosts:      ns.LANHosts,
				TailscaleIP:   ns.TailscaleIP,
				IPv6Hosts:     ns.IPv6Hosts,
				RelayURL:      curRelayURL,
				CompanionPort: compPort,
				RFBPort:       rfbPort,
				SharedKey:     sharedKey,
				Username:      ns.Username,
				Platform:      pairing.PlatformWindows,
			}.BuildURI()
			aReady, aCount, aCLIs := getAgentStatus()
			return ui.StateSnapshot{
				HostName:             ns.HostName,
				LANIP:                ns.LANIP,
				TailscaleIP:          ns.TailscaleIP,
				RFBPort:              rfbPort,
				CompanionPort:        compPort,
				RelayURL:             curRelayURL,
				RelayOverriddenByEnv: fromEnv,
				RelayConnected:       getRelayConnected(),
				PreventSleep:         powerSvc.IsAwakeLocked(),
				StartAtLogin:         getStartAtLogin(),
				Code:                 pairMgr.CurrentSnapshot(),
				PairingURI:           uri,
				RFBSecret:            state.RFBSecret,
				CaptureBackend:       capturer.BackendName(),
				AgentReady:           aReady,
				DetectedCLICount:     aCount,
				DetectedCLIs:         aCLIs,
				IsElevated:           companion.IsCurrentProcessElevated(),
			}
		},
		CopySixDigitCode: func() error {
			snap := pairMgr.CurrentSnapshot()
			if snap.Code == "" {
				return nil
			}
			if err := clipBackend.WriteText(snap.Code); err != nil {
				log.Printf("ui: copy 6-digit pairing code failed: %v", err)
				return err
			}
			return nil
		},
		RefreshSixDigit: func() {
			pairMgr.RefreshCode(true)
			// Keep relay slot network I/O strictly off the Win32 UI message-pump thread.
			select {
			case slotSyncCh <- struct{}{}:
			default:
			}
		},
		CopyLegacyPasscode: func() error {
			if err := clipBackend.WriteText(state.RFBSecret); err != nil {
				log.Printf("ui: copy legacy passcode failed: %v", err)
				return err
			}
			return nil
		},
		SetRelayURL: func(rawURL string) error {
			norm, err := storage.NormalizeRelayURL(rawURL)
			if err != nil {
				return err
			}
			state.RelayURL = norm
			if err := store.Save(state); err != nil {
				return err
			}
			relayMu.Lock()
			effectiveRelayURL = norm
			relayFromEnv = false
			relayMu.Unlock()
			relayClient.SetBaseURL(norm)
			notifyUI()
			return nil
		},
		TogglePreventSleep: func() {
			next := !powerSvc.IsAwakeLocked()
			if powerSvc.SetAwake(next) == nil {
				state.PreventSleep = next
				_ = store.Save(state)
				notifyUI()
			}
		},
		ToggleStartAtLogin: func() {
			next := !getStartAtLogin()
			if ui.SetStartAtLogin(next) == nil {
				setStartAtLogin(next)
				notifyUI()
			}
		},
		RestartAsAdmin: func(ownerHWND uintptr) error {
			if err := ui.RestartAsAdministrator(ownerHWND, os.Getpid()); err != nil {
				log.Printf("ui: restart as administrator declined or failed: %v", err)
				return err
			}
			return nil
		},
		OnWindowHandleChanged: func(hwnd uintptr) {
			companion.SetClipboardOwnerHWND(clipBackend, hwnd)
		},
		Quit: func() {},
	}, *minimized)

	uiCtrlMu.Lock()
	uiCtrl = ctrl
	uiCtrlMu.Unlock()

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		ctrl.Close()
	}()

	if err := ctrl.Run(); err != nil {
		log.Fatalf("ui run failed: %v", err)
	}
}

func networkSnapshotsEqual(a, b companion.NetworkSnapshot) bool {
	return a.HostName == b.HostName &&
		a.Username == b.Username &&
		a.LANIP == b.LANIP &&
		a.TailscaleIP == b.TailscaleIP &&
		slices.Equal(a.LANHosts, b.LANHosts) &&
		slices.Equal(a.IPv6Hosts, b.IPv6Hosts)
}
