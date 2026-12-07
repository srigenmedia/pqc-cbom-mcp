# PQC CBOM & TLS 1.3 X25519MLKEM768 MCP App

Deterministic post-quantum cryptography readiness auditor for Google Antigravity and MCP hosts.

## Capabilities
- **Interactive `ui://` MCP App** (`aux_pane` + `global` entrypoints via `@modelcontextprotocol/ext-apps`)
- **Live TLS 1.3 Hybrid Probe (`scan_domain_pqc`)**: Pure Python stdlib RFC 8446 `X25519MLKEM768` (`0x11ec`) probe with strict SSRF DNS pinning (`ssrf_guard.py`)
- **CycloneDX 1.6 CBOM Scanner (`scan_repo_cbom`)**: Classifies HNDL P0/P1/P2 findings and outputs a `0–100` readiness score + SHA-256 determination digest
- **Offline Self-Test (`run_pqc_selftest`)**: App-only verification of HRR parsing, SSRF guard, and CycloneDX 1.6 schema

## Installation
Copy or install this directory into `~/.gemini/config/plugins/pqc-cbom-mcp/` (or run `python src/pqc_cbom_mcp/server.py` over stdio).
