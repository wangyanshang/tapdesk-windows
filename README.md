# TapDesk Windows Companion (`v1.1.4`)

Pure-Go Windows companion host for [TapDesk](https://wangyanshang.github.io/tapdesk/) — low-latency remote desktop, bidirectional clipboard, LAN file drop, window focus, and an embedded `ade.v1` AI Agent Cockpit in a single self-contained user-mode executable (`CGO_ENABLED=0`, zero WebView2, zero external runtime, zero extra helper binary).

> **Release & Code Signing Status (`v1.1.4-experimental`):**
> Prebuilt Windows binaries are currently **experimental and unsigned** while our free open-source code signing application with [SignPath Foundation](https://signpath.org/) is under review. Every official binary is built publicly from this repository on GitHub-hosted `windows-latest` runners with published SHA-256 checksums. See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for current status and provenance guarantees.

## Key Features

- **Single-File Pure-Go Host (`CGO_ENABLED=0`)**: Native Win32 system tray and DPI-aware bilingual Pairing Card (English / Chinese via `GetUserDefaultUILanguage`), DXGI screen capture, Win32 mouse/keyboard injection, built-in RFB 3.8 server (`:5900`, fallback `:5901`) supporting LAN/Tailscale plus global unicast IPv6 (`2000::/3`) with mandatory VNC Auth and per-IP (`/64` for IPv6) brute-force rate limiting, and zero external DLL or runtime dependencies.
- **End-to-End Encrypted Control & 5G Relay**:
  - Local `:5910` Companion control channel sealed with **AES-256-GCM** + timestamp skew & replay guard and strict private/LAN/Tailscale/loopback IP allowlisting (remains strictly closed to global unicast IPv6 `2000::/3`).
  - Single-use 6-digit **`MTP2`** pairing (automatic passwordless login, 10-second rotation grace, 5-attempt 60-second cooldown) and zero-secret QR pairing (first connect prompts for the 8-character compatibility passcode shown on the Pairing Card).
  - **`MT3E`** full-duplex X25519 + HKDF-SHA256 + AES-256-GCM end-to-end encrypted relay tunnel (supports the default Global Edge Relay or any self-hosted relay via UI or `TAPDESK_RELAY_URL`).
  - Secrets persisted locally encrypted with **Windows DPAPI**, plus a bounded sanitized diagnostic log at `%APPDATA%\MacTapWindows\tapdesk.log` (max 1 MiB, single `.old` rotation, strictly zero secrets).
- **Embedded `ade.v1` AI Agent Cockpit & High-Risk Command Guard**:
  - Multiplexed inside the existing `:5910` encrypted control channel and `MT3E` tunnel (single pairing, zero extra TCP port).
  - Honest local CLI probing (`Claude Code`, `Codex CLI`, `OpenCode`, optional `Orca`, and `Custom CLI`) with zero placeholder sessions or fake approvals.
  - Unbypassable **30-second two-step confirmation guard** intercepting destructive POSIX/Git Bash and Windows `cmd.exe`/PowerShell commands (`rm -rf`, `git push --force`, `git reset --hard`, `Remove-Item -Recurse -Force`, `rd /s /q`, `del /f /s /q`, `format`, `diskpart`, `reg delete`, `bcdedit`, `Invoke-Expression` / `-EncodedCommand`, split-write/multi-line smuggling) with authoritative server-side 2 KB context inspection.
- **Productivity & Window Control**: Bidirectional text/image `clipboard.v2`, encrypted `MTF1` LAN file drop (blocked over 5G relay), Win32 `SetThreadExecutionState` keepalive, and normalized `windows.focus` support.

## First Launch on Windows (SmartScreen & Checksum Verification)

Until SignPath Foundation code signing is active on official releases, Windows Defender SmartScreen may display an *"Unknown publisher"* prompt on first launch:

1. **Verify SHA-256 Checksum** against the `SHA256SUMS.txt` attached to the GitHub Release (in PowerShell):
   ```powershell
   Get-FileHash .\TapDesk-Windows-1.1.4-amd64.exe -Algorithm SHA256
   ```
2. **Launch past SmartScreen (2 steps)**:
   - Click **More info** (*更多信息*) on the SmartScreen dialog.
   - Confirm the filename matches the verified download, then click **Run anyway** (*仍要运行*).

When Windows Defender Firewall prompts on first run, allow **Private networks** so LAN mDNS discovery, RFB (`:5900`), and Companion (`:5910`) work on your local network.

### User-Mode Scope Boundaries

TapDesk Windows Companion intentionally runs in standard **user mode** by default (no mandatory administrator elevation, no Session 0 Windows Service):

- Controlling elevated Administrator windows (such as Task Manager) requires clicking **Restart as Administrator** in the Pairing Card or system tray menu (user-approved UAC launch via `ShellExecuteW("runas")`).
- UAC Secure Desktop prompts and the `Win+L` Windows lock screen cannot be captured or controlled remotely.
- No kernel drivers or system-wide hooks are installed.

### Clean Uninstall

Because TapDesk Windows Companion is a portable single-file executable, removing it is completely reversible:

1. Right-click the TapDesk tray icon and uncheck **Start at Login** (or delete the `MacTapWindows` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`), then click **Quit**.
2. *(Optional)* Remove locally stored DPAPI pairing state by deleting `%APPDATA%\MacTapWindows`.
3. Delete the portable `TapDesk-Windows-*.exe` file.

## Build from Source

Requires **Go 1.24+** (`go.mod` uses `go 1.24.3` with only one third-party dependency: `github.com/gorilla/websocket`, BSD-2-Clause). Note: `go.mod` retains `module mactap-windows` (and entrypoint `./cmd/mactap-windows`) to preserve `v1.1.x` build compatibility and clean build metadata.

```sh
# 1. Static analysis across targets
go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go vet ./...

# 2. Run unit & security regression tests with race detector
MACTAP_SKIP_LIVE_RELAY=1 go test -race -count=1 ./...

# 3. Cross-compile reproducible Windows GUI binaries (amd64 & arm64)
VERSION=1.1.4
LDFLAGS="-s -w -H=windowsgui -X mactap-windows/companion.CompanionVersion=${VERSION} -X mactap-windows/ade.HelperVersion=${VERSION} -X mactap-windows/ui.AppVersion=${VERSION}"

GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o dist/TapDesk-Windows-${VERSION}-amd64.exe ./cmd/mactap-windows
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o dist/TapDesk-Windows-${VERSION}-arm64.exe ./cmd/mactap-windows
```

## Governance & Documentation

- [Code Signing Policy](CODE_SIGNING_POLICY.md) — SignPath Foundation attribution, signing scope, and release provenance
- [Security Policy](SECURITY.md) — Vulnerability disclosure, threat model, and build provenance
- [Privacy Policy](PRIVACY.md) — Zero-telemetry local-first design and E2EE relay guarantees
- [MIT License](LICENSE) — Open-source license terms
- [TapDesk Homepage](https://wangyanshang.github.io/tapdesk/) — Mobile clients and user documentation
