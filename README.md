# `syzygy-airs-mcp-firewall-go`

Apache-2.0 Go 1.24 Fail-Closed **Model Context Protocol (MCP) & Agentic AI Tool-Call Firewall** with **NIST FIPS 204 `ML-DSA-87`** (`4,627 B`) signed policy receipts, `SHA-512 || SHA3-512` digests, and **OASIS SARIF 2.1.0** export.

> **FIPS 140-3 CMVP Honesty Notice:** This pure-Go SDK uses Go 1.24 stdlib (`crypto/sha3`, `net/netip`) and `github.com/cloudflare/circl v1.6.4`. Pure-Go software packages are **not** NIST CMVP FIPS 140-3 validated cryptographic modules.

## Install

```bash
go get github.com/arrowv14342492abdoul-ship-it/syzygy-airs-mcp-firewall-go@v1.0.0
```

## CLI Usage

```bash
go run ./cmd/airs-mcp-firewall-go
go run ./cmd/airs-mcp-firewall-go --input ./tool_call.json --format sarif
go test -race -v ./...
```

## Defenses

- **Prompt Injection & Unicode Smuggling (`AIRS-PI-01/02`):** Blocks system-prompt/delimiter overrides and invisible Unicode Tag (`U+E0000..E007F`), zero-width, and BiDi override characters.
- **SSRF / Loopback / Cloud IMDS (`AIRS-SSRF-01..03`):** Blocks RFC 1918, loopback, link-local, AWS/GCP IMDS (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), CGNAT (`100.64/10`), ULA (`fc00::/7`), and `::ffff:` IPv4-mapped IPv6 bypasses.
- **MCP Tool-Shadowing & Description Poisoning (`AIRS-SHADOW-01/02`):** Detects covert instructions inside tool descriptions and cross-server tool name hijacking.
- **Filesystem Traversal & Secret Egress (`AIRS-EGRESS-01/02`):** Blocks `../`, `~/.ssh`, `~/.aws/credentials`, `/etc/shadow`, `.env`, private keys, and cloud/API secret tokens.
- **Signed Receipts (`ML-DSA-87`):** `SealDecisionReceipt` & `VerifyDecisionReceipt` bind every allow/block decision to a `4,627 B` FIPS 204 `ML-DSA-87` signature verified strictly against caller-pinned public keys.

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) · [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial).
