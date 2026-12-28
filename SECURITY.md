# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.1.x` | Yes |
| `< 1.1.0` | No |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue:

1. **Preferred — GitHub Security Advisories**: Open a private report at [https://github.com/wangyanshang/tapdesk-windows/security/advisories/new](https://github.com/wangyanshang/tapdesk-windows/security/advisories/new).
2. **Email Contact**: Send details to [support@mailezhi.cn](mailto:support@mailezhi.cn).

Please include reproduction steps, affected version/commit, and impact assessment. We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.

## Threat Model & Security Controls

TapDesk Windows Companion is designed with defense-in-depth for remote desktop and local AI CLI orchestration:

- **Transport & Pairing Cryptography**:
  - Companion control channel (`:5910`) uses **AES-256-GCM** per-frame encryption with a 120-second timestamp skew window and 300-second replay-ID deduplication guard.
  - Remote relay tunnels use **`MT3E`** (mutual HMAC-authenticated ephemeral X25519 ECDH + HKDF-SHA256 + directional AES-256-GCM keys + strict monotonic sequence checks).
  - **`MTP2`** 6-digit pairing codes are single-use, rotate automatically with a 10-second grace window, and enforce a 60-second cooldown after 5 consecutive failures.
  - QR pairing URIs never embed VNC passcodes or secrets.
- **Network & File-Transfer Isolation**:
  - Companion control listener (`:5910`) strictly enforces a private IP allowlist (RFC 1918 LAN, Tailscale CGNAT `100.64.0.0/10`, link-local, loopback) before reading the first byte and rejects all global unicast IPv6 (`2000::/3`). Built-in RFB (`:5900`/`:5901`) additionally allows direct global unicast IPv6 (`2000::/3`) protected by mandatory VNC Auth (`SecurityType 2` only), memory-bounded per-IP (`/64` for IPv6) brute-force lockout (5 failures / 5 min -> 15 min lockout), and pre-auth concurrency/deadline caps.
  - `MTF1` file drop enforces strict filename sanitization, containment checks against path traversal/symlink escape, disk headroom checks, and a 3-layer block preventing relay-tunneled file transfers.
- **`ade.v1` Agent Cockpit High-Risk Command Guard**:
  - Intercepts destructive POSIX/Git Bash and Windows `cmd.exe`/PowerShell commands with a single-use, client-bound, 30-second confirmation challenge (`CONFIRM_REQUIRED`).
  - Protects against split-chunk writes, `Ctrl+U` buffer desync, multi-line smuggling, option injection, and spoofed approval contexts (via authoritative server-side 2 KB log inspection).
  - Enforces explicit workdir allowlisting (rejecting bare home directories, `.ssh`, Windows reserved device names, NTFS Alternate Data Streams, and escaping symlinks) and strict app-launch allowlisting.
- **User-Mode Privilege Boundary & Secret Storage**:
  - Runs strictly in unprivileged user mode (no Windows Service, no kernel drivers, no UAC Secure Desktop bypass).
  - Local host secrets are protected at rest via **Windows DPAPI**.

## Build Provenance & Verification

- Official release binaries are built exclusively on GitHub-hosted `windows-latest` runners from tagged commits via `.github/workflows/release.yml` using `CGO_ENABLED=0` and `-trimpath`.
- Every official release includes a `SHA256SUMS.txt` manifest so users can verify downloaded binaries before execution.
- Code signing governance and SignPath Foundation status are documented in [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).
