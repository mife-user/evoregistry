# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` (GA) | ✅ |
| `< 1.0.0` | ❌ |

## Security Architecture Highlights

EvoRegistry is engineered with a **Fail-Closed, zero-trust default posture**:

- **Authentication & RBAC**: Outside `--dev`, control-plane APIs, `/mcp`, `/mcp/sse`, `/metrics`, and all Mode B internal RPCs refuse to start or serve requests without explicit credentials. Tokens are verified with SHA-256 + constant-time comparison across 5 least-privilege roles with Segregation of Duties (SoD).
- **Dual-Lock Security Gateway**: Blocks `darwin` actors from mutating `security_manifest`, `contract`, `side_effect_level`, or `runtime_fingerprint`; Python artifacts are scanned via isolated `python -I -X utf8` AST analysis (Fail-Closed outside `--dev`).
- **Network & Egress Defense**: Transparent proxy and webhook dispatchers block loopback, private RFC 1918/6598, link-local, cloud metadata (`169.254.169.254`), IPv4-mapped IPv6, NAT64, DNS Rebinding, and unsafe redirects.
- **Container Hardening**: Digest-pinned multi-stage `Dockerfile` (`control-plane` Distroless + `runtime` Alpine), non-root UID `65532`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and per-component Helm `NetworkPolicy`.
- **Supply Chain**: Pure Go standard library (0 third-party Go modules), SHA-pinned GitHub Actions, `govulncheck`, Trivy scans, and 7 native Go fuzz targets.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab) to submit a private report.
2. Include affected version/commit, reproduction steps or PoC, impact assessment, and any suggested mitigation.
3. We aim to acknowledge reports within **48 hours** and coordinate disclosure once a fix is verified.
