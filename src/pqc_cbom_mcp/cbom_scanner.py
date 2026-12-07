# pqc-scan: ignore-file
"""Stateless CycloneDX 1.6 CBOM scanner for code and configuration snippets."""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass

MAX_SNIPPET_BYTES = 128 * 1024
ESCALATE_CONTEXT_RE = re.compile(r"(?:kms|backup|archive|root_ca|encrypt)", re.IGNORECASE)


@dataclass(frozen=True)
class CbomRule:
    rule_id: str
    name: str
    primitive: str
    pattern: re.Pattern[str]
    severity: str
    quantum_safe: bool
    nist_level: int
    remediation: str


RULES: tuple[CbomRule, ...] = (
    CbomRule("PQC-HASH-LEGACY", "MD5 / SHA-1", "hash", re.compile(r"\b(md5|sha-?1)\b", re.I), "P0", False, 0, "Replace MD5/SHA-1 with SHA-256 or SHA-384+."),
    CbomRule("PQC-TLS-LEGACY", "TLS 1.0 / 1.1", "protocol", re.compile(r"\bTLSv?1\.[01]\b", re.I), "P0", False, 0, "Enforce TLS 1.3 minimum with TLS 1.2 fallback disabled."),
    CbomRule("PQC-RSA-ASYM", "RSA / RS256", "pke", re.compile(r"\b(RSA(?:-\d{3,4})?|RS(?:256|384|512)|PS(?:256|384|512)|rsaEncryption)\b"), "P1", False, 0, "Plan migration to ML-DSA (FIPS 204) or hybrid KEM."),
    CbomRule("PQC-ECC-ASYM", "ECC / ECDSA / X25519", "signature", re.compile(r"\b(ECDSA|ECDH|ES(?:256|384|512)|secp256r1|prime256v1|P-256|secp384r1|Ed25519|X25519)(?!MLKEM)\b"), "P1", False, 0, "Adopt hybrid X25519MLKEM768 for key exchange and ML-DSA for signatures."),
    CbomRule("PQC-AES-128", "AES-128", "ae", re.compile(r"\bAES[-_ ]?128\b", re.I), "P2", False, 0, "Upgrade symmetric encryption to AES-256-GCM for Grover margin."),
    CbomRule("PQC-SAFE-MLKEM", "ML-KEM / Hybrid KEM", "kem", re.compile(r"\b(X25519MLKEM768|ML-KEM(?:-\d{3,4})?|mlkem\d*|Kyber\d*)\b", re.I), "SAFE", True, 3, "Keep hybrid mode active alongside CNSA 2.0 monitoring."),
    CbomRule("PQC-SAFE-MLDSA", "ML-DSA / SLH-DSA", "signature", re.compile(r"\b(ML-DSA(?:-\d{2})?|SLH-DSA[^\s,;]*|Dilithium\d*)\b", re.I), "SAFE", True, 3, "Maintain algorithm-agile verification paths."),
)


def scan_text(text: str, source: str = "snippet.txt") -> list[dict[str, object]]:
    """Scan text lines for cryptographic asset references."""
    lines = text.splitlines()
    if any("pqc-scan: ignore-file" in ln for ln in lines[:5]):
        return []
    hits: list[dict[str, object]] = []
    for idx, line in enumerate(lines, start=1):
        for rule in RULES:
            if not rule.pattern.search(line):
                continue
            sev = rule.severity
            if rule.rule_id in ("PQC-RSA-ASYM", "PQC-ECC-ASYM") and ESCALATE_CONTEXT_RE.search(line):
                sev = "P0"
            hits.append({
                "rule_id": rule.rule_id,
                "name": rule.name,
                "primitive": rule.primitive,
                "severity": sev,
                "quantum_safe": rule.quantum_safe,
                "nist_level": rule.nist_level,
                "location": source,
                "line": idx,
                "remediation": rule.remediation,
            })
    return hits


def build_cbom(findings: list[dict[str, object]], subject: str, content_hash: str) -> dict[str, object]:
    """Build a CycloneDX 1.6 CBOM payload from scanner findings."""
    grouped: dict[tuple[str, str, str], list[dict[str, object]]] = {}
    for item in findings:
        key = (str(item["rule_id"]), str(item["name"]), str(item["primitive"]))
        grouped.setdefault(key, []).append(item)

    components: list[dict[str, object]] = []
    for i, ((_, name, primitive), items) in enumerate(sorted(grouped.items()), start=1):
        first = items[0]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{i}",
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": primitive,
                    "nistQuantumSecurityLevel": int(first["nist_level"]),
                },
            },
            "evidence": {
                "occurrences": [{"location": str(x["location"]), "line": int(x["line"])} for x in items]
            },
        })
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_OID, content_hash)}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {"component": {"type": "application", "name": subject}},
        "components": components,
    }


def scan_snippet(content: str, filename: str = "snippet.txt") -> dict[str, object]:
    """Validate snippet size, scan crypto primitives, and return CBOM + score."""
    raw = content.encode("utf-8")
    if len(raw) > MAX_SNIPPET_BYTES:
        raise ValueError("Snippet exceeds 128 KB maximum limit.")
    content_hash = hashlib.sha256(raw).hexdigest()
    findings = scan_text(content, filename or "snippet.txt")
    summary = {
        "p0": sum(1 for f in findings if f["severity"] == "P0"),
        "p1": sum(1 for f in findings if f["severity"] == "P1"),
        "p2": sum(1 for f in findings if f["severity"] == "P2"),
        "quantum_safe": sum(1 for f in findings if f["quantum_safe"]),
    }
    penalty = min(100, summary["p0"] * 25 + summary["p1"] * 10 + summary["p2"] * 5)
    bonus = min(15, summary["quantum_safe"] * 5)
    score = max(0, min(100, 100 - penalty + (bonus if (summary["p0"] + summary["p1"]) == 0 else 0)))
    cbom = build_cbom(findings, filename or "snippet.txt", content_hash)
    remediations = sorted({str(f["remediation"]) for f in findings if not f["quantum_safe"]})
    return {
        "cbom": cbom,
        "summary": summary,
        "findings": findings,
        "remediation": remediations,
        "readiness_score": score,
        "determination_sha256": content_hash,
    }
