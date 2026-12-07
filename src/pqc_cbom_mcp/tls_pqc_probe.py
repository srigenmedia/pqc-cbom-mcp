"""Zero-dependency RFC 8446 TLS 1.3 X25519MLKEM768 and X.509/HSTS prober."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import socket
import ssl
import struct
from typing import Any

from ssrf_guard import Target

HRR_MAGIC = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
GROUP_MLKEM768, GROUP_KYBER_DRAFT = 0x11EC, 0x6399
OID_RSA = bytes.fromhex("06092A864886F70D010101")
OID_EC = bytes.fromhex("06072A8648CE3D0201")
OID_P256, OID_P384, OID_P521 = bytes.fromhex("06082A8648CE3D030107"), bytes.fromhex("06052B81040022"), bytes.fromhex("06052B81040023")
OID_ED25519 = bytes.fromhex("06032B6570")
SIG_ALGOS = bytes.fromhex("040308040401050308050501080606010807")


def build_client_hello(sni: str, group: int) -> bytes:
    """Build a minimal TLS 1.3 ClientHello with empty key_share to elicit HRR."""
    sni_b = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_b)) + sni_b
    exts = (
        struct.pack("!HHH", 0x0000, len(sni_entry) + 2, len(sni_entry)) + sni_entry
        + struct.pack("!HHHH", 0x000A, 4, 2, group)
        + struct.pack("!HHH", 0x000D, len(SIG_ALGOS) + 2, len(SIG_ALGOS)) + SIG_ALGOS
        + struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
        + struct.pack("!HHBB", 0x002D, 2, 1, 1)
        + struct.pack("!HHH", 0x0033, 2, 0)
    )
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + bytes.fromhex("0006130113021303") + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_response(data: bytes) -> dict[str, Any]:
    """Parse a TLS ServerHello, HelloRetryRequest, or Alert record."""
    if len(data) < 5:
        return {"kind": "unknown", "selected_group": None, "alert": None}
    rec_type, rec_len = data[0], struct.unpack("!H", data[3:5])[0]
    payload = data[5 : 5 + rec_len]
    if rec_type == 0x15 and len(payload) >= 2:
        return {"kind": "alert", "selected_group": None, "alert": payload[1]}
    if rec_type != 0x16 or len(payload) < 42 or payload[0] != 0x02:
        return {"kind": "unknown", "selected_group": None, "alert": None}
    sh = payload[4:]
    is_hrr = sh[2:34] == HRR_MAGIC
    pos = 35 + sh[34] + 3
    if pos + 2 > len(sh):
        return {"kind": "hrr" if is_hrr else "server_hello", "selected_group": None, "alert": None}
    end = min(len(sh), pos + 2 + struct.unpack("!H", sh[pos : pos + 2])[0])
    pos += 2
    selected_group = None
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", sh[pos : pos + 4])
        if ext_type == 0x0033 and ext_len >= 2:
            selected_group = struct.unpack("!H", sh[pos + 4 : pos + 6])[0]
        pos += 4 + ext_len
    return {"kind": "hrr" if is_hrr else "server_hello", "selected_group": selected_group, "alert": None}


def _probe_group(target: Target, group: int, timeout: float) -> bool:
    sock = socket.socket(target.family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target.ip, 443))
        sock.sendall(build_client_hello(target.fqdn, group))
        buf = bytearray()
        while len(buf) < 5:
            c = sock.recv(4096)
            if not c:
                return False
            buf.extend(c)
        need = 5 + struct.unpack("!H", buf[3:5])[0]
        while len(buf) < need:
            c = sock.recv(4096)
            if not c:
                break
            buf.extend(c)
        parsed = parse_server_response(bytes(buf))
        return parsed["kind"] in ("hrr", "server_hello") and parsed["selected_group"] == group
    except OSError:
        return False
    finally:
        sock.close()


def _der_len(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    return int.from_bytes(buf[pos + 1 : pos + 1 + n], "big"), pos + 1 + n


def _inspect_key_der(der: bytes) -> tuple[str, int]:
    if OID_ED25519 in der:
        return ("Ed25519", 256)
    if OID_EC in der:
        for oid, name, bits in ((OID_P384, "ECDSA P-384", 384), (OID_P521, "ECDSA P-521", 521), (OID_P256, "ECDSA P-256", 256)):
            if oid in der:
                return (name, bits)
        return ("ECDSA", 256)
    idx = der.find(OID_RSA)
    if idx != -1:
        bs = der.find(b"\x03", idx + len(OID_RSA))
        if bs != -1 and bs + 4 < len(der):
            _, p = _der_len(der, bs + 1)
            if p + 2 < len(der) and der[p] == 0x00 and der[p + 1] == 0x30:
                _, sp = _der_len(der, p + 2)
                if sp + 2 < len(der) and der[sp] == 0x02:
                    mlen, mp = _der_len(der, sp + 1)
                    mod = der[mp : mp + mlen]
                    bits = (len(mod) - 1) * 8 if mod and mod[0] == 0 else len(mod) * 8
                    return (f"RSA {bits}", bits)
        return ("RSA", 0)
    return ("Unknown", 0)


def _parse_headers(raw_head: bytes, fqdn: str) -> tuple[dict[str, Any], str]:
    hdrs = {k.strip().lower(): v.strip() for ln in raw_head.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace").splitlines()[1:] if ":" in ln for k, v in [ln.split(":", 1)]}
    hsts_raw = hdrs.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts_raw, re.I)
    hsts = {"present": bool(hsts_raw), "max_age": int(m.group(1)) if m else 0, "include_subdomains": "includesubdomains" in hsts_raw.lower(), "preload": "preload" in hsts_raw.lower()}
    srv, via = hdrs.get("server", "").lower(), hdrs.get("via", "").lower()
    if "cloudflare" in srv or "cf-ray" in hdrs:
        edge = "Cloudflare"
    elif "x-amz-cf-id" in hdrs or "cloudfront" in via:
        edge = "CloudFront"
    elif srv in ("gws", "esf") or "google frontend" in srv or "1.1 google" in via:
        edge = "Google"
    elif "akamai" in srv or any(k.startswith("x-akamai") for k in hdrs):
        edge = "Akamai"
    elif "fastly" in srv or any("fastly" in k for k in hdrs):
        edge = "Fastly"
    else:
        edge = f"Direct ({fqdn})"
    return hsts, edge


def score_assessment(mlkem: bool, kyber: bool, tls_ver: str, cipher: str, hsts: dict[str, Any], cert: dict[str, Any]) -> tuple[int, str, str, str]:
    """Compute score (0-100), grade, HNDL risk tier, and CNSA 2.0 status."""
    pts = (45 if mlkem else (25 if kyber else 0)) + (20 if tls_ver == "TLSv1.3" else (8 if tls_ver == "TLSv1.2" else 0))
    pts += 10 if ("AES_256_GCM" in cipher or "CHACHA20" in cipher) else (5 if "AES_128_GCM" in cipher else 0)
    pts += 10 if hsts.get("max_age", 0) >= 31536000 else (5 if hsts.get("present") else 0)
    alg, bits = str(cert.get("key_algorithm", "")), int(cert.get("key_bits", 0))
    if cert.get("valid"):
        pts += 10 if ("P-384" in alg or "P-521" in alg or "Ed25519" in alg or ("RSA" in alg and bits >= 3072)) else 5
        pts += 5 if int(cert.get("days_remaining", 0)) >= 14 else 0
    grade = "A+" if pts >= 95 else ("A" if pts >= 85 else ("B" if pts >= 70 else ("C" if pts >= 55 else ("D" if pts >= 40 else "F"))))
    tier = "LOW" if mlkem else ("MEDIUM" if kyber else ("HIGH" if tls_ver == "TLSv1.3" else "CRITICAL"))
    return pts, grade, tier, ("HYBRID_KEM_READY" if mlkem else ("DRAFT_KYBER_ONLY" if kyber else "NOT_READY"))


def probe(target: Target, timeout: float = 5.0) -> dict[str, Any]:
    """Run live PQC hybrid KEM, TLS 1.3, certificate, and HSTS checks."""
    mlkem = _probe_group(target, GROUP_MLKEM768, timeout)
    kyber = False if mlkem else _probe_group(target, GROUP_KYBER_DRAFT, timeout)
    tls_ver, cipher, edge = "unknown", "unknown", "unknown"
    cert: dict[str, Any] = {"valid": False, "key_algorithm": "Unknown", "key_bits": 0, "days_remaining": 0}
    hsts: dict[str, Any] = {"present": False, "max_age": 0, "include_subdomains": False, "preload": False}
    raw_sock = socket.socket(target.family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    try:
        raw_sock.connect((target.ip, 443))
        with ssl.create_default_context().wrap_socket(raw_sock, server_hostname=target.fqdn) as ss:
            tls_ver, cipher = ss.version() or "unknown", (ss.cipher() or ("unknown",))[0]
            info, der = ss.getpeercert() or {}, ss.getpeercert(binary_form=True) or b""
            alg, bits = _inspect_key_der(der)
            subj, iss = dict(x[0] for x in info.get("subject", ())), dict(x[0] for x in info.get("issuer", ()))
            na = str(info.get("notAfter", ""))
            days = max(0, (dt.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc) - dt.datetime.now(dt.timezone.utc)).days) if na else 0
            cert = {"valid": True, "subject_cn": subj.get("commonName", target.fqdn), "issuer_org": iss.get("organizationName", iss.get("commonName", "Unknown")), "not_after": na, "days_remaining": days, "sans_count": len(info.get("subjectAltName", ())), "key_algorithm": alg, "key_bits": bits}
            ss.sendall(f"HEAD / HTTP/1.1\r\nHost: {target.fqdn}\r\nUser-Agent: KavachPQC-Probe/1.0\r\nConnection: close\r\n\r\n".encode("ascii"))
            buf = bytearray()
            while len(buf) < 65536 and (chunk := ss.recv(4096)):
                buf.extend(chunk)
                if b"\r\n\r\n" in buf:
                    break
            hsts, edge = _parse_headers(bytes(buf), target.fqdn)
    except (ssl.SSLCertVerificationError, OSError):
        pass
    finally:
        raw_sock.close()

    score, grade, tier, cnsa = score_assessment(mlkem, kyber, tls_ver, cipher, hsts, cert)
    findings, rem = [], []
    if not mlkem:
        findings.append("Hybrid ML-KEM (X25519MLKEM768 / 0x11ec) not negotiated in TLS 1.3 handshake.")
        rem.append("Enable TLS 1.3 hybrid key exchange X25519MLKEM768 at your CDN/LB (Cloudflare, AWS ALB/CloudFront, GCP LB, or OpenSSL 3.5+).")
    if tls_ver != "TLSv1.3":
        findings.append(f"Negotiated {tls_ver} instead of TLSv1.3.")
        rem.append("Enforce TLS 1.3 on public listeners to support hybrid post-quantum key establishment.")
    if hsts.get("max_age", 0) < 31536000:
        findings.append("Strict-Transport-Security max-age is missing or below 31536000 seconds.")
        rem.append("Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.")
    if not cert.get("valid"):
        findings.append("X.509 leaf certificate verification failed.")
        rem.append("Serve a valid publicly trusted certificate chain matching the hostname.")

    core: dict[str, Any] = {"domain": target.fqdn, "engine_version": "1.0.0", "mlkem768_supported": mlkem, "kyber_draft_supported": kyber, "tls_version": tls_ver, "cipher": cipher, "certificate": cert, "hsts": hsts, "edge_provider": edge, "score": score, "grade": grade, "hndl_risk_tier": tier, "cnsa2_status": cnsa, "findings": findings, "remediation": rem}
    digest = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    core["assessed_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core["determination_sha256"] = digest
    return core
