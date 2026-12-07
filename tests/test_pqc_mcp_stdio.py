"""Stdio JSON-RPC integration tests for pqc-cbom-mcp MCP App server."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PKG_ROOT = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = PKG_ROOT / "src" / "pqc_cbom_mcp" / "server.py"


class PqcCbomMcpTests(unittest.TestCase):
    def test_pqc_mcp_app_wire_contract(self) -> None:
        async def run_check() -> None:
            params = StdioServerParameters(
                command=sys.executable,
                args=[str(SERVER_SCRIPT)],
            )
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init = await session.initialize()
                    self.assertIsNotNone(init.capabilities.resources)

                    tools = {t.name: t for t in (await session.list_tools()).tools}
                    self.assertIn("open_pqc_auditor", tools)
                    self.assertIn("scan_domain_pqc", tools)
                    self.assertIn("scan_repo_cbom", tools)
                    open_meta = tools["open_pqc_auditor"].meta or {}
                    self.assertEqual(open_meta.get("ui", {}).get("resourceUri"), "ui://pqc-cbom/app.html")
                    entrypoints = open_meta.get("com.google.antigravity/ui", {}).get("entrypoints", [])
                    self.assertEqual([e["type"] for e in entrypoints], ["aux_pane", "global"])

                    res_list = await session.list_resources()
                    uris = {str(r.uri): r for r in res_list.resources}
                    self.assertEqual(uris["ui://pqc-cbom/app.html"].mimeType, "text/html;profile=mcp-app")

                    html = (await session.read_resource("ui://pqc-cbom/app.html")).contents[0].text
                    self.assertIn("PQC CBOM", html)
                    self.assertIn("<script>", html)

                    ssrf_res = await session.call_tool("scan_domain_pqc", {"domain": "169.254.169.254"})
                    self.assertTrue(ssrf_res.isError)

                    with tempfile.TemporaryDirectory() as td:
                        sample = Path(td) / "auth.yaml"
                        sample.write_text("jwt_alg: RS256\nkms_encrypt: RSA-2048\n", encoding="utf-8")
                        cbom_res = await session.call_tool("scan_repo_cbom", {"path": td})
                        self.assertFalse(cbom_res.isError)
                        sc = cbom_res.structuredContent
                        self.assertEqual(sc["report"]["cbom"]["bomFormat"], "CycloneDX")
                        self.assertEqual(sc["report"]["cbom"]["specVersion"], "1.6")
                        self.assertGreaterEqual(sc["report"]["summary"]["p0"], 1)

                    self_res = await session.call_tool("run_pqc_selftest", {})
                    self.assertFalse(self_res.isError)
                    self.assertTrue(self_res.structuredContent["passed"])

        asyncio.run(run_check())


if __name__ == "__main__":
    unittest.main()
