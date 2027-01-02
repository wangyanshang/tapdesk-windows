# Code Signing Policy

## Attribution & Current Status

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

> **Current Status:** *Application submitted / pending approval.*
> Prebuilt Windows release binaries (`v1.1.4-experimental`) are currently distributed unsigned alongside verifiable `SHA256SUMS.txt` digests built exclusively on official GitHub-hosted `windows-latest` runners. Automated Authenticode signing through SignPath will be enabled for official GitHub Release assets immediately upon approval by SignPath Foundation.

## Signing Scope

Only official release binaries built from signed/tagged `v*` commits on the `main` branch of `https://github.com/wangyanshang/tapdesk-windows` via official GitHub-hosted `windows-latest` runners (`.github/workflows/release.yml`) are eligible for code signing:

- `TapDesk-Windows-*-amd64.exe` — Windows x86-64 user-mode companion binary (`CGO_ENABLED=0`, `-trimpath`)
- `TapDesk-Windows-*-arm64.exe` — Windows ARM64 user-mode companion binary (`CGO_ENABLED=0`, `-trimpath`)

No third-party binaries, pull request previews, local developer builds, or non-release CI artifacts are submitted for signing.

## Team Roles & Access Control

TapDesk Windows Companion is maintained by an individual open-source maintainer. All release and signing roles are explicitly assigned and governed as follows:

| Role | Member | Responsibility |
| --- | --- | --- |
| **Committer** | `@wangyanshang` | Authors changes, maintains dependencies, and reviews external contributions |
| **Reviewer** | `@wangyanshang` | Reviews all pull requests, security checks, and CI test results before merge into `main` |
| **Approver** | `@wangyanshang` | Tags official `v*` releases and approves SignPath signing requests for verified GitHub Actions artifacts |

### Security & Contribution Controls

- **Mandatory 2FA / MFA**: Two-factor authentication (2FA/MFA) is strictly enforced on GitHub and SignPath accounts for every authorized Committer, Reviewer, and Approver.
- **External Contributions**: External pull requests cannot directly trigger release signing or access signing credentials; every external pull request requires explicit maintainer review, passing CI (`go vet` and `go test -race`), and merge by `@wangyanshang`.
- **Least-Privilege CI & Provenance**:
  - `.github/workflows/windows-ci.yml` runs with read-only `contents: read` permissions and never accesses signing secrets.
  - `.github/workflows/release.yml` builds binaries exclusively on GitHub-hosted `windows-latest` runners with `-trimpath` and `CGO_ENABLED=0`, uploads the artifact directly to GitHub Actions, and (once approved) submits that GitHub Actions artifact ID to SignPath without ever exporting private signing keys to runners or local workstations.

## Related Policies

- [Privacy Policy](PRIVACY.md) — Zero-telemetry, local-first, end-to-end encrypted design
- [Security Policy](SECURITY.md) — Vulnerability disclosure process and threat model
- [MIT License](LICENSE) — Open-source license
