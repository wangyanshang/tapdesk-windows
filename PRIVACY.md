# Privacy Policy

TapDesk Windows Companion is a local-first, zero-telemetry open-source application.

## Core Privacy Commitments

- **Zero Telemetry & Zero Analytics**: This program does not include analytics SDKs, crash telemetry uploaders, advertising identifiers, usage tracking, or behavioral profiling.
- **No Account Required**: No user registration, login, email address, or cloud profile is required to pair or operate TapDesk Windows Companion.
- **Local-First Networking**:
  - On your local network (LAN) or Tailscale mesh, screen frames, input events, clipboard sync, file drops, and `ade.v1` Agent Cockpit commands travel directly between your devices.
  - Peer connections to the local Companion control listener (`:5910`) are strictly restricted to private LAN, Tailscale CGNAT (`100.64.0.0/10`), link-local, and loopback addresses (never exposed to global unicast IPv6 `2000::/3`).
  - Peer connections to the built-in RFB listener (`:5900`/`:5901`) allow private LAN, Tailscale CGNAT, link-local, loopback, and global unicast IPv6 (`2000::/3`), protected by mandatory VNC Auth (`SecurityType 2` only), per-IP (`/64` for IPv6) brute-force lockout (5 failures in 5 minutes -> 15-minute lockout), and pre-auth concurrency/deadline caps.
- **End-to-End Encryption (E2EE) Over Optional Relay**:
  - When remote access over 5G/internet is enabled via the optional relay, all payload traffic is end-to-end encrypted using the **`MT3E`** protocol (ephemeral X25519 + HKDF-SHA256 + AES-256-GCM with monotonic sequence numbers).
  - The relay forwards opaque ciphertext only and cannot decrypt screen content, keyboard/mouse input, clipboard items, or Agent Cockpit sessions.
  - Users can point the companion to a self-hosted relay at any time via the Pairing Card UI or the `TAPDESK_RELAY_URL` environment variable.
  - LAN file drop (`MTF1`) is strictly restricted to local networks and is never transmitted through the relay.
- **Local Encrypted Secret Storage**:
  - Persistent pairing keys and local host configuration are stored solely on your Windows machine and encrypted at rest using **Windows DPAPI** (`%APPDATA%\MacTapWindows\state.dat`).
  - Optional local Agent Cockpit audit logs store metadata only and never record raw user prompt payloads or secret keys.
  - Bounded local diagnostic logs are written to `%APPDATA%\MacTapWindows\tapdesk.log` (max 1 MiB with single `.old` rotation), stay strictly on your local machine, and are redacted to never record passwords, `rfbSecret`, `SharedKey`, pairing codes, auth challenges/responses, tokens, or raw clipboard/command payloads.

## Full Privacy Policy & Contact

- **Web Privacy Policy**: [https://wangyanshang.github.io/tapdesk/privacy/](https://wangyanshang.github.io/tapdesk/privacy/)
- **Privacy & Support Contact**: [support@mailezhi.cn](mailto:support@mailezhi.cn)
