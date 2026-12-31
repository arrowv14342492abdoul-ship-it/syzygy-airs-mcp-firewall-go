# Security Policy — `syzygy-airs-mcp-firewall-go`

- **Fail-Closed Posture:** Rejects malformed URLs, private/loopback/IMDS/IPv4-mapped IPv6 targets, invisible Unicode tag smuggling, tool shadowing, path traversal, secret leaks, and oversized payloads (>64 KiB).
- **CMVP Honesty Notice:** Pure-Go `ML-DSA-87` signing via `github.com/cloudflare/circl v1.6.4` is **NOT** a NIST CMVP FIPS 140-3 validated module.
- **Vulnerability Disclosure:** Report security issues via GitHub Security Advisories or `security@syzygy-pqc.eu` (**Syzygy Holdings B.V.**, Netherlands · Standalone EU Entity).
