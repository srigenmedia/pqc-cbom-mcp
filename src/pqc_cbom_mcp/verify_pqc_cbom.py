# pqc-scan: ignore-file
"""CLI auditor and self-test for pqc-cbom-auditor."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cbom_scanner import build_cbom, scan_text  # noqa: E402
from ssrf_guard import SsrfError, validate_target  # noqa: E402
from tls_pqc_probe import GROUP_MLKEM768, HRR_MAGIC, parse_server_response, probe  # noqa: E402

SKIP_DIRS = {"node_modules", "dist", ".git", ".wrangler", "build", "coverage", "__pycache__", ".venv", ".pytest_cache"}
SCAN_EXTS = {".ts", ".js", ".mjs", ".py", ".go", ".tf", ".toml", ".yaml", ".yml", ".json", ".pem", ".conf"}


def scan_directory(root: Path) -> dict[str, object]:
    """Walk directory skipping vendor/ignore dirs and emit CycloneDX 1.6 CBOM."""
    findings: list[dict[str, object]] = []
    scanned = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in SCAN_EXTS:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        rel = str(p.relative_to(root)).replace("\\", "/")
        findings.extend(scan_text(text, rel))

    digest = hashlib.sha256(json.dumps(findings, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    summary = {
        "files_scanned": scanned,
        "p0": sum(1 for f in findings if f["severity"] == "P0"),
        "p1": sum(1 for f in findings if f["severity"] == "P1"),
        "p2": sum(1 for f in findings if f["severity"] == "P2"),
        "quantum_safe": sum(1 for f in findings if f["quantum_safe"]),
    }
    return {
        "cbom": build_cbom(findings, root.name or "repository", digest),
        "summary": summary,
        "findings": findings,
        "remediation": sorted({str(f["remediation"]) for f in findings if not f["quantum_safe"]}),
        "readiness_score": max(0, 100 - min(100, summary["p0"] * 25 + summary["p1"] * 10 + summary["p2"] * 5)),
        "determination_sha256": digest,
    }


def run_selftest() -> int:
    """Verify HRR parser, SSRF guard, and CycloneDX 1.6 CBOM rules offline."""
    import struct

    ext = struct.pack("!HHH", 0x0033, 2, GROUP_MLKEM768)
    sh = b"\x03\x03" + HRR_MAGIC + b"\x00\x13\x02\x00" + struct.pack("!H", len(ext)) + ext
    hrr_rec = b"\x16\x03\x03" + struct.pack("!H", len(sh) + 4) + b"\x02" + len(sh).to_bytes(3, "big") + sh
    parsed = parse_server_response(hrr_rec)
    assert parsed["kind"] == "hrr" and parsed["selected_group"] == GROUP_MLKEM768
    alert = parse_server_response(b"\x15\x03\x03\x00\x02\x02\x28")
    assert alert["kind"] == "alert" and alert["alert"] == 40
    try:
        validate_target("169.254.169.254")
        raise AssertionError("Expected SSRF rejection")
    except SsrfError:
        pass
    hits = scan_text("alg: RS256\nkms_encrypt: RSA-2048\n", "test.yaml")
    cbom = build_cbom(hits, "test.yaml", "0" * 64)
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    assert any(h["severity"] == "P0" for h in hits)
    print(json.dumps({"selftest": "ok", "skill": "pqc-cbom-auditor", "checks": 4}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="PQC CBOM & TLS 1.3 X25519MLKEM768 Auditor")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--scan-domain", default="")
    ap.add_argument("--scan-path", default="")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()
    if args.scan_domain:
        result = probe(validate_target(args.scan_domain))
    elif args.scan_path:
        result = scan_directory(Path(args.scan_path).resolve())
    else:
        ap.error("Specify --selftest, --scan-domain, or --scan-path")
        return 2

    out_text = json.dumps(result, indent=2) + "\n"
    if args.json_out:
        Path(args.json_out).write_text(out_text, encoding="utf-8", newline="\n")
    print(out_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
