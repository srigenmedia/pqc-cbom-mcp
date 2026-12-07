"""PQC CBOM & TLS 1.3 X25519MLKEM768 MCP App server (SEP-1865 ui://)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp.server.fastmcp import FastMCP

PKG_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = PKG_DIR.parent.parent
if str(PKG_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_DIR))

from ssrf_guard import SsrfError, validate_target  # noqa: E402
from tls_pqc_probe import probe  # noqa: E402
from verify_pqc_cbom import run_selftest, scan_directory  # noqa: E402

APP_URI = "ui://pqc-cbom/app.html"
UI_HTML_PATH = PLUGIN_ROOT / "ui" / "dist" / "app.html"

mcp = FastMCP("pqc-cbom-mcp")

PANE_META = {
    "ui": {"resourceUri": APP_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "PQC CBOM Auditor"},
            {"type": "global", "title": "PQC CBOM Auditor"},
        ]
    },
}
INLINE_META = {"ui": {"resourceUri": APP_URI}}
APP_ONLY_META = {"ui": {"visibility": ["app"]}}


@mcp.resource(
    APP_URI,
    name="PQC CBOM Auditor UI",
    mime_type="text/html;profile=mcp-app",
    meta={"ui": {"prefersBorder": False}},
)
def pqc_app_html() -> str:
    if UI_HTML_PATH.exists():
        return UI_HTML_PATH.read_text(encoding="utf-8")
    return "<!doctype html><html><body><p>Build ui/dist/app.html first.</p></body></html>"


@mcp.tool(
    name="open_pqc_auditor",
    title="PQC CBOM Auditor",
    description="Open the interactive PQC CBOM & TLS 1.3 X25519MLKEM768 Auditor UI.",
    meta=PANE_META,
)
async def open_pqc_auditor(default_target: str = "") -> types.CallToolResult:
    payload: dict[str, Any] = {
        "mode": "welcome",
        "defaultTarget": default_target,
        "standards": ["NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "NSA CNSA 2.0", "CycloneDX 1.6 CBOM"],
    }
    return types.CallToolResult(
        content=[types.TextContent(type="text", text="Opened PQC CBOM & TLS 1.3 X25519MLKEM768 Auditor UI.")],
        structuredContent=payload,
    )


@mcp.tool(
    name="scan_domain_pqc",
    title="Probe Public Domain for TLS 1.3 X25519MLKEM768",
    description="Run an SSRF-pinned RFC 8446 TLS 1.3 hybrid post-quantum key-exchange probe on a public HTTPS domain.",
    meta=INLINE_META,
)
async def scan_domain_pqc(domain: str) -> types.CallToolResult:
    try:
        validated = validate_target(domain)
    except SsrfError as exc:
        return types.CallToolResult(
            isError=True,
            content=[types.TextContent(type="text", text=f"SSRF Guard rejected '{domain}': {exc}")],
            structuredContent={"mode": "error", "error": str(exc), "domain": domain},
        )
    result = await asyncio.to_thread(probe, validated)
    result_obj: dict[str, Any] = {"mode": "domain", "domain": domain, "probe": result}
    hybrid = bool(result.get("mlkem768_supported") or result.get("pqc_hybrid_supported"))
    summary = f"PQC TLS Probe {domain}: hybrid_pqc={hybrid} | selected_group={result.get('selected_group_name', result.get('selected_group', 'unknown'))}"
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=summary)],
        structuredContent=result_obj,
    )


@mcp.tool(
    name="scan_repo_cbom",
    title="Scan Repository for CycloneDX 1.6 CBOM",
    description="Scan a local directory for quantum-vulnerable crypto and emit CycloneDX 1.6 CBOM JSON + HNDL P0/P1/P2 readiness score.",
    meta=INLINE_META,
)
async def scan_repo_cbom(path: str) -> types.CallToolResult:
    target = Path(path).resolve()
    if not target.exists() or not target.is_dir():
        return types.CallToolResult(
            isError=True,
            content=[types.TextContent(type="text", text=f"Directory not found: {target}")],
            structuredContent={"mode": "error", "error": f"Directory not found: {target}"},
        )
    report = await asyncio.to_thread(scan_directory, target)
    s = report["summary"]
    summary = (
        f"CBOM Scan {target.name}: readiness={report['readiness_score']}/100 | "
        f"files={s['files_scanned']} | P0={s['p0']} P1={s['p1']} P2={s['p2']} safe={s['quantum_safe']}"
    )
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=summary)],
        structuredContent={"mode": "repo", "path": str(target), "report": report},
    )


@mcp.tool(
    name="run_pqc_selftest",
    title="Run Offline PQC Self-Test",
    description="App-only offline verification of RFC 8446 HRR parsing, SSRF guard, and CycloneDX 1.6 CBOM generation.",
    meta=APP_ONLY_META,
)
async def run_pqc_selftest() -> types.CallToolResult:
    def _run() -> dict[str, Any]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_selftest()
        return {"mode": "selftest", "passed": rc == 0, "checks": 4}

    res = await asyncio.to_thread(_run)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(res))],
        structuredContent=res,
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
