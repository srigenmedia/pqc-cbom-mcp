---
name: pqc-cbom-auditor
description: "Audits repositories and public domains for quantum-vulnerable cryptography using CycloneDX 1.6 CBOM JSON, HNDL P0/P1/P2 severity tiers, and live RFC 8446 X25519MLKEM768 TLS 1.3 probes."
---

# PQC CBOM Auditor

Deterministic post-quantum cryptography readiness skill paired with the `pqc_cbom_auditor` `ui://` MCP App.

## Tools
- `open_pqc_auditor`: Opens the interactive **PQC CBOM Auditor** side-pane / sidebar UI.
- `scan_domain_pqc(domain)`: Runs an SSRF-pinned RFC 8446 TLS 1.3 `X25519MLKEM768` (`0x11ec`) probe on a public HTTPS domain.
- `scan_repo_cbom(path)`: Scans a local directory and emits CycloneDX 1.6 CBOM JSON, HNDL P0/P1/P2 counts, and readiness score (`0–100`).

## Guardrails
- Rejects IP literals, `localhost`, `.internal`/`.local`, non-`443` ports, and private/link-local DNS targets (`ssrf_guard.py`).
- Skips vendor/build dirs (`node_modules`, `dist`, `.git`, `.venv`) and files carrying `pqc-scan: ignore-file`.
