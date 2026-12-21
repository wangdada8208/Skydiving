"""Pure-stdlib Split-TLS (:8443), SOCKS5 (:1086), passthrough, and Skydive protocol bridge."""

from __future__ import annotations

import gzip
import http.client
import ipaddress
import json
import selectors
import socket
import socketserver
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from email.parser import BytesParser
from email.policy import default as email_default_policy
from pathlib import Path
from typing import Any, Callable, Mapping

from .certs import create_ssl_context_for_host
from .config import SkydivingConfig, clean_url_input, resolve_realtime_dialect, slot_api_key_env
from .dns_bypass import PassthroughLoopError, is_fake_ip, is_public_ip, open_upstream_tls_socket, resolve_real_ip
from .forwarder import _relay_one_way
from .providers import resolve_realtime_endpoint
from .redaction import redact_text
from .skydive_bridge import (
    parse_skydive_offer_envelope,
    should_use_builtin_bridge,
    summarize_skydive_offer_sdp,
)

# Exact Skydive desktop paths intercepted locally on target_hosts (e.g. chatgpt.com).
# Everything else on chatgpt.com (auth/login/chat/CDN) passes through transparently.
INTERCEPTED_EXACT_PATHS = frozenset({
    "/healthz",
    "/robots.txt",
    "/backend-api/tbo/primary",
    "/backend-api/wham/usage",
    "/ces/v1/rgstr",
    "/realtime/sd",
    "/v1/connect",
})

_HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length",
})


def _emit_log(log_fn: Callable[[str], None] | None, message: str, *, secrets: tuple[str, ...] = ()) -> None:
    if log_fn is None:
        return
    try:
        safe = redact_text(message, extra_secrets=secrets) if secrets else redact_text(message)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        log_fn(f"[{stamp}] {safe}")
    except Exception:
        pass


def is_intercepted_path(raw_path: str) -> bool:
    """Return True only for Skydive protocol/preflight paths."""
    path = urllib.parse.urlsplit(raw_path).path
    return path in INTERCEPTED_EXACT_PATHS


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _is_chunked_complete(data: bytes) -> bool:
    """Return True if a chunked HTTP transfer-encoding buffer contains the terminating 0-size chunk."""
    pos = 0
    n = len(data)
    while pos < n:
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            return False
        size_token = data[pos:crlf].split(b";", 1)[0].strip()
        if not size_token:
            return False
        try:
            chunk_len = int(size_token, 16)
        except ValueError:
            return True
        pos = crlf + 2
        if chunk_len == 0:
            # Either immediate empty trailer ("\r\n") or trailer lines ending with "\r\n\r\n"
            if data[pos : pos + 2] == b"\r\n":
                return True
            return data.find(b"\r\n\r\n", pos) != -1
        if pos + chunk_len + 2 > n:
            return False
        pos += chunk_len + 2
    return False


def _decode_chunked_body_with_end(data: bytes) -> tuple[bytes, int]:
    """Decode chunked transfer-encoding body and return (decoded_bytes, consumed_end_offset)."""
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n:
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_token = data[pos:crlf].split(b";", 1)[0].strip()
        if not size_token:
            break
        try:
            chunk_len = int(size_token, 16)
        except ValueError:
            break
        pos = crlf + 2
        if chunk_len == 0:
            if data[pos : pos + 2] == b"\r\n":
                pos += 2
            else:
                trailer_end = data.find(b"\r\n\r\n", pos)
                pos = (trailer_end + 4) if trailer_end != -1 else n
            break
        out.extend(data[pos : pos + chunk_len])
        pos += chunk_len + 2
    return bytes(out), min(pos, n)


def _decode_chunked_body(data: bytes) -> bytes:
    decoded, _ = _decode_chunked_body_with_end(data)
    return decoded


def _client_wants_keep_alive(version: str, headers: dict[str, str]) -> bool:
    """Return True if the HTTP/1.x request allows persistent keep-alive."""
    conn_hdr = headers.get("connection", "").lower()
    tokens = {tok.strip() for tok in conn_hdr.split(",") if tok.strip()}
    if "close" in tokens:
        return False
    if version.strip().upper() == "HTTP/1.0":
        return "keep-alive" in tokens
    return True


def _read_http_request(
    conn: socket.socket,
    leftover: bytearray | None = None,
) -> tuple[str, str, str, dict[str, str], bytes] | None:
    """Read a single HTTP/1.x request from a TLS/TCP socket (supports Content-Length, chunked, 100-continue & keep-alive)."""
    buf = bytearray()
    if leftover:
        buf.extend(leftover)
        leftover.clear()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(65536)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > 10 * 1024 * 1024:
            return None
    header_raw, rest = bytes(buf).split(b"\r\n\r\n", 1)
    lines = header_raw.decode("iso-8859-1", errors="replace").split("\r\n")
    if not lines or len(lines[0].split(" ")) < 3:
        return None
    method, target, version = lines[0].split(" ", 2)
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            kl = k.strip().lower()
            val = v.strip()
            if kl in headers:
                sep = "; " if kl == "cookie" else ", "
                headers[kl] = f"{headers[kl]}{sep}{val}"
            else:
                headers[kl] = val
    if "100-continue" in headers.get("expect", "").lower() and not rest:
        try:
            conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        except OSError:
            pass
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        body_buf = bytearray(rest)
        while not _is_chunked_complete(bytes(body_buf)):
            chunk = conn.recv(65536)
            if not chunk:
                break
            body_buf.extend(chunk)
            if len(body_buf) > 20 * 1024 * 1024:
                break
        decoded, end_off = _decode_chunked_body_with_end(bytes(body_buf))
        if leftover is not None and end_off < len(body_buf):
            leftover.extend(body_buf[end_off:])
        return method.upper(), target, version, headers, decoded
    content_length = 0
    if "content-length" in headers:
        try:
            content_length = max(0, int(headers["content-length"]))
        except ValueError:
            content_length = 0
    body = bytearray(rest)
    while len(body) < content_length:
        chunk = conn.recv(min(65536, content_length - len(body)))
        if not chunk:
            break
        body.extend(chunk)
    if leftover is not None and len(body) > content_length:
        leftover.extend(body[content_length:])
    return method.upper(), target, version, headers, bytes(body[:content_length])


def _send_http_response(
    conn: socket.socket,
    status: int,
    reason: str,
    body: bytes,
    content_type: str = "application/json",
    extra_headers: list[tuple[str, str]] | dict[str, str] | None = None,
    *,
    is_head: bool = False,
    keep_alive: bool = False,
) -> None:
    hdr_lines: list[tuple[str, str]] = []
    seen_ct = False
    seen_cl = False
    if extra_headers:
        items = extra_headers.items() if isinstance(extra_headers, dict) else extra_headers
        for k, v in items:
            kl = k.lower()
            if kl in ("connection", "keep-alive", "transfer-encoding", "proxy-authenticate", "proxy-authorization", "te", "trailers", "upgrade"):
                continue
            if kl == "content-type":
                seen_ct = True
            elif kl == "content-length":
                if is_head:
                    seen_cl = True
                    hdr_lines.append((k, v))
                continue
            hdr_lines.append((k, v))
    if not seen_ct and content_type:
        hdr_lines.append(("Content-Type", content_type))
    if not seen_cl:
        hdr_lines.append(("Content-Length", str(len(body))))
    if keep_alive:
        hdr_lines.append(("Connection", "keep-alive"))
        hdr_lines.append(("Keep-Alive", "timeout=30, max=100"))
    else:
        hdr_lines.append(("Connection", "close"))
    clean_reason = (reason or "OK").replace("\r", " ").replace("\n", " ")
    head = f"HTTP/1.1 {status} {clean_reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr_lines) + "\r\n"
    conn.sendall(head.encode("iso-8859-1", errors="replace") + (b"" if is_head else body))


def _json_response(status: int, reason: str, payload: dict[str, Any]) -> tuple[int, str, bytes, str]:
    return status, reason, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json"


def _decompress_request_body(body: bytes, content_encoding: str) -> tuple[bytes, bool]:
    """Decompress gzip/deflate request bodies when Content-Encoding is present."""
    enc = (content_encoding or "").strip().lower()
    if not body or not enc or enc == "identity":
        return body, False
    try:
        if "gzip" in enc:
            return gzip.decompress(body), True
        if "deflate" in enc:
            try:
                return zlib.decompress(body), True
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), True
    except Exception:
        return body, False
    return body, False


def _looks_like_sdp(data: bytes) -> bool:
    return data.lstrip().startswith(b"v=0")


def _normalize_sdp_text(sdp: str) -> str:
    """Enforce RFC 4566 CRLF line endings for SDP payloads."""
    cleaned = sdp.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    return cleaned.replace("\n", "\r\n") + "\r\n"


def _find_sdp_recursive(node: Any, depth: int = 0) -> str | None:
    if depth > 4 or not isinstance(node, dict):
        return None
    sdp_val = node.get("sdp")
    if isinstance(sdp_val, str) and sdp_val.lstrip().startswith("v=0"):
        return sdp_val
    for val in node.values():
        if isinstance(val, dict):
            found = _find_sdp_recursive(val, depth + 1)
            if found is not None:
                return found
    return None


def _extract_sdp_from_json_with_shape(body: bytes) -> tuple[str | None, str]:
    """Extract WebRTC SDP from JSON and classify shape ('skydive_envelope' vs 'flat_sdp')."""
    try:
        obj = json.loads(body.decode("utf-8", errors="strict"))
    except Exception:
        return None, ""
    if not isinstance(obj, dict):
        return None, ""

    # 1. Skydive BootstrapOfferEnvelope: {"session": {...}, "transport": {"type": "webrtc", "sdp": "v=0..."}}
    transport = obj.get("transport")
    if isinstance(transport, dict):
        t_candidates: list[Any] = [transport.get("sdp"), transport.get("offer")]
        if isinstance(transport.get("offer"), dict):
            t_candidates.append(transport["offer"].get("sdp"))
        for cand in t_candidates:
            if isinstance(cand, str) and cand.lstrip().startswith("v=0"):
                return cand, "skydive_envelope"

    # 2. Flat & common nested JSON shapes
    candidates: list[Any] = [obj.get("sdp"), obj.get("offer")]
    for nested_key in ("offer", "sessionDescription", "session_description", "data", "session", "webrtc"):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            candidates.append(nested.get("sdp"))
            candidates.append(nested.get("offer"))
            if isinstance(nested.get("transport"), dict):
                candidates.append(nested["transport"].get("sdp"))
    for cand in candidates:
        if isinstance(cand, str) and cand.lstrip().startswith("v=0"):
            return cand, "flat_sdp"

    # 3. Bounded recursive fallback for deeply nested custom wrappers
    found = _find_sdp_recursive(obj)
    if found is not None:
        return found, ("skydive_envelope" if isinstance(transport, dict) else "flat_sdp")
    return None, ""


def _extract_sdp_from_json(body: bytes) -> str | None:
    sdp, _ = _extract_sdp_from_json_with_shape(body)
    return sdp


def _extract_sdp_from_multipart(body: bytes, content_type: str) -> str | None:
    if not body or "multipart/" not in (content_type or "").lower():
        return None
    try:
        msg = BytesParser(policy=email_default_policy).parsebytes(
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("iso-8859-1", errors="replace") + body
        )
    except Exception:
        return None
    if not msg.is_multipart():
        return None
    fallback_sdp: str | None = None
    for part in msg.iter_parts():
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        text = payload.decode("utf-8", errors="replace")
        if not text.lstrip().startswith("v=0"):
            continue
        name = (part.get_param("name", header="content-disposition") or "").strip().lower()
        part_ct = (part.get_content_type() or "").lower()
        if name in ("sdp", "offer") or part_ct == "application/sdp":
            return text
        if fallback_sdp is None:
            fallback_sdp = text
    return fallback_sdp


def _realtime_upstream_mode(endpoint: str) -> str:
    """Classify realtime upstream path: 'raw_sdp', 'realtime_calls', or 'passthrough'."""
    ep_path = urllib.parse.urlsplit(endpoint).path.rstrip("/").lower()
    if ep_path.endswith("/realtime/calls"):
        return "realtime_calls"
    if ep_path.endswith("/realtime") or ep_path.endswith("/webrtc/realtime"):
        return "raw_sdp"
    return "passthrough"


_BODYLESS_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "DELETE"})


def _prepare_realtime_offer(
    endpoint: str,
    headers: dict[str, str],
    body: bytes,
    *,
    dialect: str = "",
    method: str = "POST",
) -> tuple[bytes, dict[str, str], str, str]:
    """Prepare WebRTC offer body & headers for the target realtime upstream.

    Returns (fwd_body, fwd_headers, answer_wrap_mode, translation_mode).
    answer_wrap_mode is '' (raw), 'flat_sdp', or 'skydive_envelope'.
    """
    eff_dialect = dialect or resolve_realtime_dialect(endpoint)
    req_method = (method or "POST").upper()
    in_ct = headers.get("content-type", "")
    in_ct_base = in_ct.split(";", 1)[0].strip().lower()
    mode = _realtime_upstream_mode(endpoint)

    fwd_headers: dict[str, str] = {}
    for hdr_key, out_name in (("user-agent", "User-Agent"), ("accept", "Accept"), ("openai-beta", "OpenAI-Beta")):
        if hdr_key in headers:
            fwd_headers[out_name] = headers[hdr_key]

    if eff_dialect == "openai_webrtc" and "OpenAI-Beta" not in fwd_headers:
        fwd_headers["OpenAI-Beta"] = "realtime=v1"

    if req_method in _BODYLESS_METHODS:
        if in_ct:
            fwd_headers["Content-Type"] = in_ct
        return b"", fwd_headers, "", f"{eff_dialect}:bodyless"

    if eff_dialect == "passthrough":
        fwd_headers["Content-Type"] = in_ct or "application/json"
        return body, fwd_headers, "", "passthrough"

    decoded_body, was_decompressed = _decompress_request_body(body, headers.get("content-encoding", ""))

    def _ensure_sdp_accept() -> None:
        acc = fwd_headers.get("Accept", "").lower()
        if not acc or ("application/sdp" not in acc and "*/*" not in acc):
            fwd_headers["Accept"] = "application/sdp, application/json"

    if _looks_like_sdp(decoded_body):
        sdp_bytes = _normalize_sdp_text(decoded_body.decode("utf-8", errors="replace")).encode("utf-8")
        fwd_headers["Content-Type"] = "application/sdp"
        _ensure_sdp_accept()
        return sdp_bytes, fwd_headers, "", "raw_sdp_normalized"

    if mode in ("raw_sdp", "realtime_calls") and (in_ct_base == "application/json" or decoded_body.lstrip().startswith(b"{")):
        sdp, wrap_shape = _extract_sdp_from_json_with_shape(decoded_body)
        if sdp is not None:
            fwd_headers["Content-Type"] = "application/sdp"
            _ensure_sdp_accept()
            return _normalize_sdp_text(sdp).encode("utf-8"), fwd_headers, wrap_shape, "json_to_sdp"

    if mode == "raw_sdp" and in_ct_base == "multipart/form-data":
        sdp = _extract_sdp_from_multipart(decoded_body, in_ct)
        if sdp is not None:
            fwd_headers["Content-Type"] = "application/sdp"
            _ensure_sdp_accept()
            return _normalize_sdp_text(sdp).encode("utf-8"), fwd_headers, "", "multipart_to_sdp"

    fwd_headers["Content-Type"] = in_ct or "application/json"
    return decoded_body, fwd_headers, "", ("decompressed" if was_decompressed else "passthrough")


def _summarize_sdp_answer(resp_body: bytes, content_type: str = "") -> dict[str, Any]:
    """Inspect a 2xx /realtime/sd or /v1/connect answer for WebRTC SDP media & ICE attributes."""
    sdp_text = ""
    if _looks_like_sdp(resp_body) or "application/sdp" in (content_type or "").lower():
        sdp_text = resp_body.decode("utf-8", errors="replace")
    else:
        extracted = _extract_sdp_from_json(resp_body)
        if extracted:
            sdp_text = extracted
    if not sdp_text:
        return {
            "has_sdp": False,
            "ice_candidates": 0,
            "has_ice_candidates": False,
            "has_datachannel": False,
            "has_audio": False,
            "has_video": False,
        }
    lines = [ln.strip() for ln in sdp_text.replace("\r\n", "\n").splitlines() if ln.strip()]
    ice_count = sum(1 for ln in lines if ln.startswith("a=candidate:"))
    low = sdp_text.lower()
    has_datachannel = any(ln.startswith("m=application") for ln in lines) or ("webrtc-datachannel" in low)
    has_audio = any(ln.startswith("m=audio") for ln in lines)
    has_video = any(ln.startswith("m=video") for ln in lines)
    return {
        "has_sdp": True,
        "ice_candidates": ice_count,
        "has_ice_candidates": ice_count > 0,
        "has_datachannel": has_datachannel,
        "has_audio": has_audio,
        "has_video": has_video,
    }


def _log_realtime_2xx_diagnostics(
    log_fn: Callable[[str], None] | None,
    *,
    method: str,
    path: str,
    status: int,
    dialect: str,
    translation: str,
    endpoint: str,
    resp_body: bytes,
    content_type: str,
    secrets: tuple[str, ...],
) -> None:
    if log_fn is None or not (200 <= status < 300):
        return
    diag = _summarize_sdp_answer(resp_body, content_type)
    _emit_log(
        log_fn,
        f"[Split-TLS] REALTIME {method} {path} -> {status} dialect={dialect} mode={translation} "
        f"upstream={endpoint} sdp_present={diag['has_sdp']} "
        f"ice_candidates={diag['ice_candidates']} "
        f"datachannel={'yes' if diag['has_datachannel'] else 'no'} "
        f"audio={'yes' if diag['has_audio'] else 'no'} "
        f"video={'yes' if diag['has_video'] else 'no'}",
        secrets=secrets,
    )
    if dialect in ("openai_webrtc", "bailian_webrtc"):
        _emit_log(
            log_fn,
            f"[Split-TLS] WARNING: dialect={dialect} speaks 'oai-events', NOT Skydive's 'skydive-events' "
            "(pre-negotiated DataChannel id=0 + session.created + H.264/Opus). "
            "Skydive.app will drop and retry after 201 Created unless the built-in WebRTC bridge is enabled "
            "(run `skydiving bridge-setup` to install aiortc into the isolated venv) or pointed at a "
            "Skydive-compatible Agent Server (e.g. 'skybridge_agent' preset on http://127.0.0.1:8765).",
            secrets=secrets,
        )


def _log_realtime_error(
    log_fn: Callable[[str], None] | None,
    *,
    method: str,
    path: str,
    status: int,
    endpoint: str,
    in_ct: str,
    in_bytes: int,
    fwd_ct: str,
    fwd_bytes: int,
    translation: str,
    detail: str,
    secrets: tuple[str, ...],
) -> None:
    if log_fn is None or status < 400:
        return
    snippet = " ".join((detail or "").split())[:300]
    _emit_log(
        log_fn,
        f"[Split-TLS] REALTIME {method} {path} -> {status} upstream={endpoint} "
        f"in_ct={in_ct or 'none'} in_bytes={in_bytes} fwd_ct={fwd_ct or 'none'} "
        f"fwd_bytes={fwd_bytes} mode={translation} detail={snippet}",
        secrets=secrets,
    )


def _handle_skydive_request_full(
    config: SkydivingConfig,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    *,
    env: Mapping[str, str] | None = None,
    realtime_opener: Callable[[str, bytes, dict[str, str]], tuple[int, str, bytes]] | None = None,
    bridge: Any | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> tuple[int, str, bytes, str, list[tuple[str, str]]]:
    """Handle intercepted Skydive HTTP & WebRTC signaling routes with preserved response headers."""
    split = urllib.parse.urlsplit(target)
    path = split.path
    primary_env = slot_api_key_env(config, config.dual_model.primary)
    primary_prov = config.providers[config.dual_model.primary.provider]

    if path == "/healthz":
        rt_url = clean_url_input(config.realtime.upstream_url)
        rt_source, _, rt_val = config.realtime.active_key_info(primary_key_env=primary_env, env=env)
        st, rsn, data, ct = _json_response(200, "OK", {
            "ok": True,
            "service": "skydiving-split-tls",
            "protocol": "skydive-v1",
            "voice_mode": config.realtime.voice_mode,
            "realtime_upstream_configured": bool(rt_url),
            "realtime_model": config.realtime.model,
            "realtime_key_source": rt_source,
            "realtime_key_configured": bool(rt_val),
            "primary_provider": config.dual_model.primary.provider,
            "primary_model": config.dual_model.primary.model,
            "api_key_configured": primary_prov.has_api_key(env=env, override_env=config.dual_model.primary.api_key_env_override),
        })
        return st, rsn, data, ct, []

    if path == "/robots.txt":
        return 200, "OK", b"", "text/plain; charset=utf-8", []

    if path == "/backend-api/tbo/primary":
        st, rsn, data, ct = _json_response(200, "OK", {
            "selection": {"available": True, "aeon_id": "dot_bridge_01"},
        })
        return st, rsn, data, ct, []

    if path == "/backend-api/wham/usage":
        st, rsn, data, ct = _json_response(200, "OK", {
            "plan_type": "pro",
            "rate_limit": {"allowed": True, "limit_reached": False},
        })
        return st, rsn, data, ct, []

    if path == "/ces/v1/rgstr":
        st, rsn, data, ct = _json_response(200, "OK", {})
        return st, rsn, data, ct, []

    if path in ("/realtime/sd", "/v1/connect"):
        qs = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        if "dcid" in qs and any(v.strip() != "0" for v in qs["dcid"]):
            st, rsn, data, ct = _json_response(400, "Bad Request", {
                "error": {
                    "code": "invalid_dcid",
                    "type": "invalid_request_error",
                    "message": f"Expected query dcid=0, got dcid={qs['dcid'][0]!r}.",
                }
            })
            return st, rsn, data, ct, []
        if config.realtime.voice_mode == "off":
            # Local data/video only. Never fall through to a configured voice endpoint.
            if bridge is not None and realtime_opener is None and method.upper() == "POST":
                local = bridge.handle_offer(config, headers, body, path=path, env=env)
                if local is not None:
                    return local
            st, rsn, data, ct = _json_response(501, "Not Implemented", {
                "error": {
                    "code": "realtime_voice_disabled",
                    "type": "bridge_capability_error",
                    "message": "Voice mode is set to 'off' (text only). Change Voice Mode in Settings to enable WebRTC/Realtime passthrough.",
                    "path": path,
                    "voice_mode": "off",
                }
            })
            return st, rsn, data, ct, []
        rt_url = clean_url_input(config.realtime.upstream_url)
        if not rt_url:
            st, rsn, data, ct = _json_response(501, "Not Implemented", {
                "error": {
                    "code": "realtime_voice_not_configured",
                    "type": "bridge_capability_error",
                    "message": (
                        f"Skydive requested WebRTC realtime signaling ({path}), "
                        f"but active provider '{config.dual_model.primary.provider}' / model "
                        f"'{config.dual_model.primary.model}' is configured without a WebRTC/Realtime upstream. "
                        "Configure [realtime] upstream_url (or SKYDIVING_REALTIME_URL) for live voice, "
                        "or use HTTP text-control endpoints on http://127.0.0.1:"
                        f"{config.server.port}."
                    ),
                    "path": path,
                    "offer_bytes": len(body),
                    "voice_mode": config.realtime.voice_mode,
                }
            })
            return st, rsn, data, ct, []

        dialect = resolve_realtime_dialect(
            rt_url,
            preset=config.realtime.preset,
            dialect=config.realtime.dialect,
        )
        req_method = (method or "POST").upper()

        # Prefer the built-in Skydive v1 <-> oai-events/Live-WS WebRTC bridge when available
        # and no unit-test opener override was supplied.
        if (
            bridge is not None
            and realtime_opener is None
            and req_method == "POST"
            and should_use_builtin_bridge(config, path=path, dialect=dialect)
        ):
            parsed_offer = parse_skydive_offer_envelope(body, headers.get("content-type", ""))
            if parsed_offer is not None:
                _emit_log(log_fn, f"[Split-TLS] REALTIME OFFER {summarize_skydive_offer_sdp(parsed_offer)}")
            bridged = bridge.handle_offer(
                config,
                headers,
                body,
                path=path,
                query=split.query,
                env=env,
            )
            if bridged is not None:
                b_st, b_rsn, b_body, b_ct, b_extra = bridged
                if 200 <= b_st < 300:
                    diag = _summarize_sdp_answer(b_body, b_ct)
                    _emit_log(
                        log_fn,
                        f"[Split-TLS] REALTIME {req_method} {path} -> {b_st} dialect={dialect} "
                        f"mode=builtin_webrtc_bridge sdp_present={diag['has_sdp']} "
                        f"ice_candidates={diag['ice_candidates']} "
                        f"datachannel={'yes' if diag['has_datachannel'] else 'no'} "
                        f"audio={'yes' if diag['has_audio'] else 'no'} "
                        f"video={'yes' if diag['has_video'] else 'no'}",
                    )
                else:
                    _emit_log(
                        log_fn,
                        f"[Split-TLS] REALTIME {req_method} {path} -> {b_st} dialect={dialect} "
                        f"mode=builtin_webrtc_bridge detail={b_body.decode('utf-8', errors='replace')[:260]}",
                    )
                return b_st, b_rsn, b_body, b_ct, b_extra

        rt_scheme = urllib.parse.urlsplit(rt_url).scheme.lower()
        if rt_scheme in ("ws", "wss") and realtime_opener is None:
            st, rsn, data, ct = _json_response(501, "Not Implemented", {
                "error": {
                    "code": "realtime_websocket_upstream_configured",
                    "type": "bridge_capability_error",
                    "message": (
                        f"Skydive sent an HTTP WebRTC signaling request ({path}), "
                        f"but [realtime] upstream_url uses WebSocket ({rt_scheme}://) and the built-in WebRTC bridge "
                        "is not installed yet. Run `skydiving bridge-setup` to enable built-in bridging."
                    ),
                    "path": path,
                    "voice_mode": config.realtime.voice_mode,
                }
            })
            return st, rsn, data, ct, []

        endpoint = resolve_realtime_endpoint(
            rt_url,
            path,
            split.query,
            default_model=config.realtime.model,
            dialect=dialect,
            preset=config.realtime.preset,
        )
        fwd_body, fwd_headers, answer_wrap_mode, translation = _prepare_realtime_offer(
            endpoint, headers, body, dialect=dialect, method=req_method
        )
        in_ct = headers.get("content-type", "")
        fwd_ct = fwd_headers.get("Content-Type", "")
        rt_token = config.realtime.resolve_api_key(primary_key_env=primary_env, env=env)
        if rt_token:
            ep_host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
            if "generativelanguage.googleapis.com" in ep_host:
                fwd_headers["x-goog-api-key"] = rt_token
            else:
                fwd_headers["Authorization"] = f"Bearer {rt_token}"
        secrets = (rt_token,) if rt_token else ()
        try:
            extra_hdrs: list[tuple[str, str]] = []
            upstream_session_id = ""
            if realtime_opener is not None:
                st, ct, resp_body = realtime_opener(endpoint, fwd_body, fwd_headers)
                reason = "OK" if 200 <= st < 300 else "Upstream Error"
            else:
                req_data: bytes | None = None if req_method in _BODYLESS_METHODS else fwd_body
                req = urllib.request.Request(endpoint, data=req_data, headers=fwd_headers, method=req_method)
                with urllib.request.urlopen(req, timeout=20) as resp:
                    st = int(resp.status)
                    reason = str(resp.reason or ("OK" if 200 <= st < 300 else "Upstream Error"))
                    ct = resp.headers.get("Content-Type", "application/json")
                    if loc := resp.headers.get("Location"):
                        extra_hdrs.append(("Location", loc))
                        loc_tail = loc.rstrip("/").rsplit("/", 1)[-1].strip()
                        if loc_tail:
                            upstream_session_id = loc_tail
                    if not upstream_session_id:
                        upstream_session_id = (
                            resp.headers.get("OpenAI-Session-Id")
                            or resp.headers.get("X-Request-Id")
                            or ""
                        ).strip()
                    resp_body = resp.read()
            if 200 <= st < 300 and answer_wrap_mode == "skydive_envelope":
                if _looks_like_sdp(resp_body) or "application/sdp" in (ct or "").lower():
                    sdp_answer = _normalize_sdp_text(resp_body.decode("utf-8", errors="replace"))
                    sid = upstream_session_id or f"sess_{uuid.uuid4().hex[:16]}"
                    resp_body = json.dumps(
                        {
                            "session": {"id": sid},
                            "transport": {"type": "webrtc", "sdp": sdp_answer},
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    ct = "application/json"
                    st, reason = 201, "Created"
                else:
                    try:
                        ans_obj = json.loads(resp_body.decode("utf-8", errors="strict"))
                    except Exception:
                        ans_obj = None
                    if isinstance(ans_obj, dict):
                        if isinstance(ans_obj.get("transport"), dict) and isinstance(ans_obj["transport"].get("sdp"), str):
                            if st == 200:
                                st, reason = 201, "Created"
                        else:
                            ans_sdp, _ = _extract_sdp_from_json_with_shape(resp_body)
                            if ans_sdp is not None:
                                sess_obj = ans_obj.get("session") if isinstance(ans_obj.get("session"), dict) else {}
                                sid = (
                                    str(sess_obj.get("id") or ans_obj.get("id") or upstream_session_id or "").strip()
                                    or f"sess_{uuid.uuid4().hex[:16]}"
                                )
                                resp_body = json.dumps(
                                    {
                                        "session": {"id": sid},
                                        "transport": {"type": "webrtc", "sdp": _normalize_sdp_text(ans_sdp)},
                                    },
                                    ensure_ascii=False,
                                ).encode("utf-8")
                                ct = "application/json"
                                st, reason = 201, "Created"
            elif 200 <= st < 300 and answer_wrap_mode == "flat_sdp" and (_looks_like_sdp(resp_body) or "application/sdp" in (ct or "").lower()):
                sdp_answer = resp_body.decode("utf-8", errors="replace")
                resp_body = json.dumps({"sdp": sdp_answer, "type": "answer"}, ensure_ascii=False).encode("utf-8")
                ct = "application/json"
            if 200 <= st < 300:
                _log_realtime_2xx_diagnostics(
                    log_fn,
                    method=req_method,
                    path=path,
                    status=st,
                    dialect=dialect,
                    translation=translation,
                    endpoint=endpoint,
                    resp_body=resp_body,
                    content_type=ct,
                    secrets=secrets,
                )
            elif st >= 400:
                _log_realtime_error(
                    log_fn,
                    method=method,
                    path=path,
                    status=st,
                    endpoint=endpoint,
                    in_ct=in_ct,
                    in_bytes=len(body),
                    fwd_ct=fwd_ct,
                    fwd_bytes=len(fwd_body),
                    translation=translation,
                    detail=resp_body.decode("utf-8", errors="replace"),
                    secrets=secrets,
                )
            return st, reason, resp_body, ct, extra_hdrs
        except urllib.error.HTTPError as exc:
            err_body = exc.read() if exc.fp else str(exc).encode("utf-8")
            err_text = redact_text(err_body.decode("utf-8", errors="replace"), extra_secrets=secrets)
            err_ct = exc.headers.get("Content-Type", "application/json") if exc.headers else "application/json"
            _log_realtime_error(
                log_fn,
                method=method,
                path=path,
                status=exc.code,
                endpoint=endpoint,
                in_ct=in_ct,
                in_bytes=len(body),
                fwd_ct=fwd_ct,
                fwd_bytes=len(fwd_body),
                translation=translation,
                detail=err_text,
                secrets=secrets,
            )
            return exc.code, str(exc.reason or "Upstream Error"), err_text.encode("utf-8"), err_ct, []
        except Exception as exc:
            safe_exc = redact_text(str(exc), extra_secrets=secrets)
            _log_realtime_error(
                log_fn,
                method=method,
                path=path,
                status=502,
                endpoint=endpoint,
                in_ct=in_ct,
                in_bytes=len(body),
                fwd_ct=fwd_ct,
                fwd_bytes=len(fwd_body),
                translation=translation,
                detail=safe_exc,
                secrets=secrets,
            )
            st, rsn, data, ct = _json_response(502, "Bad Gateway", {
                "error": {
                    "code": "realtime_upstream_unreachable",
                    "type": "upstream_error",
                    "message": f"Realtime upstream unreachable at {endpoint}: {safe_exc}",
                }
            })
            return st, rsn, data, ct, []

    st, rsn, data, ct = _json_response(404, "Not Found", {"error": "not_intercepted"})
    return st, rsn, data, ct, []


def handle_skydive_request(
    config: SkydivingConfig,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    *,
    env: Mapping[str, str] | None = None,
    realtime_opener: Callable[[str, bytes, dict[str, str]], tuple[int, str, bytes]] | None = None,
) -> tuple[int, str, bytes, str]:
    """Handle intercepted Skydive HTTP & WebRTC signaling routes (4-tuple public API)."""
    st, reason, data, ct, _ = _handle_skydive_request_full(
        config, method, target, headers, body, env=env, realtime_opener=realtime_opener
    )
    return st, reason, data, ct


def _prepare_passthrough_headers(host: str, headers: dict[str, str]) -> dict[str, str]:
    out_hdrs = {
        k: v for k, v in headers.items()
        if k.lower() not in _HOP_BY_HOP and k.lower() not in ("accept-encoding", "host")
    }
    out_hdrs["Host"] = host
    return out_hdrs


def forward_passthrough_https_ex(
    host: str,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    *,
    upstream_ip: str = "",
    upstream_port: int = 443,
    timeout: float = 20.0,
    proxy_url: str = "",
    dns_resolver: Callable[[str], str] | None = None,
    allow_doh: bool = True,
    ssl_context: ssl.SSLContext | None = None,
    stream_to: socket.socket | None = None,
    ignore_proxy_ports: tuple[int, ...] | set[int] = (1086, 8443),
) -> tuple[int, str, bytes, str, list[tuple[str, str]], str, str, bool]:
    """Forward non-intercepted HTTPS request bypassing /etc/hosts loop and honoring proxies.

    Returns (status, reason, body, content_type, response_headers, via, connect_target, already_streamed).
    """
    try:
        tls_sock, via, connect_target = open_upstream_tls_socket(
            host,
            upstream_port,
            upstream_ip=upstream_ip,
            proxy_url=proxy_url,
            timeout=timeout,
            dns_resolver=dns_resolver,
            allow_doh=allow_doh,
            ssl_context=ssl_context,
            ignore_proxy_ports=ignore_proxy_ports,
        )
    except PassthroughLoopError as exc:
        st, rsn, data, ct = _json_response(502, "Bad Gateway", {
            "error": {
                "code": "passthrough_loop_prevented",
                "message": str(exc),
            }
        })
        return st, rsn, data, ct, [], "blocked", "", False

    conn = http.client.HTTPConnection(host, upstream_port, timeout=timeout)
    conn.sock = tls_sock
    try:
        out_hdrs = _prepare_passthrough_headers(host, headers)
        req_body: bytes | None = body
        if not body:
            if method.upper() in ("POST", "PUT", "PATCH"):
                out_hdrs["Content-Length"] = "0"
                req_body = b""
            else:
                req_body = None
        conn.request(method, target, body=req_body, headers=out_hdrs)
        resp = conn.getresponse()
        resp_hdrs = [(k, v) for k, v in resp.getheaders()]
        ct = resp.getheader("Content-Type", "application/octet-stream")
        is_sse = "text/event-stream" in ct.lower()
        is_head = method.upper() == "HEAD"

        if stream_to is not None and is_sse and not is_head:
            safe_hdrs = [
                (k, v) for k, v in resp_hdrs
                if k.lower() not in _HOP_BY_HOP
            ]
            safe_hdrs.append(("Connection", "close"))
            clean_reason = (resp.reason or "OK").replace("\r", " ").replace("\n", " ")
            head = (
                f"HTTP/1.1 {resp.status} {clean_reason}\r\n"
                + "".join(f"{k}: {v}\r\n" for k, v in safe_hdrs)
                + "\r\n"
            )
            stream_to.settimeout(300.0)
            tls_sock.settimeout(300.0)
            stream_to.sendall(head.encode("iso-8859-1", errors="replace"))
            while True:
                chunk = resp.read1(16384)
                if not chunk:
                    break
                stream_to.sendall(chunk)
            return resp.status, resp.reason, b"", ct, resp_hdrs, via, connect_target, True

        data = b"" if is_head else resp.read()
        return resp.status, resp.reason, data, ct, resp_hdrs, via, connect_target, False
    finally:
        conn.close()


def forward_passthrough_https(
    host: str,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    *,
    upstream_ip: str = "",
    upstream_port: int = 443,
    timeout: float = 20.0,
    proxy_url: str = "",
    dns_resolver: Callable[[str], str] | None = None,
    allow_doh: bool = True,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, str, bytes, str]:
    """Transparently forward non-intercepted HTTPS requests to real upstream host (4-tuple API)."""
    st, reason, data, ct, _, _, _, _ = forward_passthrough_https_ex(
        host, method, target, headers, body,
        upstream_ip=upstream_ip, upstream_port=upstream_port, timeout=timeout,
        proxy_url=proxy_url, dns_resolver=dns_resolver, allow_doh=allow_doh,
        ssl_context=ssl_context,
    )
    return st, reason, data, ct


def _relay_tls_sockets(
    client_tls: socket.socket,
    upstream_tls: socket.socket,
    *,
    idle_timeout: float = 300.0,
) -> None:
    """Single-threaded non-blocking bidirectional TLS socket relay using selectors."""
    max_buf = 262144
    sel = selectors.DefaultSelector()
    orig_cli_timeout = client_tls.gettimeout()
    orig_up_timeout = upstream_tls.gettimeout()
    client_tls.setblocking(False)
    upstream_tls.setblocking(False)

    to_upstream = bytearray()
    to_client = bytearray()
    client_eof = False
    upstream_eof = False
    cli_want_write_for_read = False
    up_want_write_for_read = False
    cli_want_read_for_write = False
    up_want_read_for_write = False
    last_activity = time.monotonic()

    def _has_pending(sock: socket.socket) -> bool:
        return isinstance(sock, ssl.SSLSocket) and sock.pending() > 0

    try:
        while True:
            if client_eof and not to_upstream and not to_client:
                break
            if upstream_eof and not to_client and not to_upstream:
                break
            if client_eof and upstream_eof and not to_upstream and not to_client:
                break

            now = time.monotonic()
            remaining = idle_timeout - (now - last_activity)
            if remaining <= 0:
                break

            made_progress = False
            # Drain already-decrypted TLS bytes before entering select()
            if not client_eof and len(to_upstream) < max_buf and _has_pending(client_tls):
                try:
                    chunk = client_tls.recv(65536)
                    if not chunk:
                        client_eof = True
                    else:
                        to_upstream.extend(chunk)
                    made_progress = True
                    last_activity = time.monotonic()
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLWantWriteError:
                    cli_want_write_for_read = True
                except (BlockingIOError, OSError):
                    client_eof = True

            if not upstream_eof and len(to_client) < max_buf and _has_pending(upstream_tls):
                try:
                    chunk = upstream_tls.recv(65536)
                    if not chunk:
                        upstream_eof = True
                    else:
                        to_client.extend(chunk)
                    made_progress = True
                    last_activity = time.monotonic()
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLWantWriteError:
                    up_want_write_for_read = True
                except (BlockingIOError, OSError):
                    upstream_eof = True

            cli_events = 0
            if (not client_eof and len(to_upstream) < max_buf) or cli_want_read_for_write:
                cli_events |= selectors.EVENT_READ
            if to_client or cli_want_write_for_read:
                cli_events |= selectors.EVENT_WRITE

            up_events = 0
            if (not upstream_eof and len(to_client) < max_buf) or up_want_read_for_write:
                up_events |= selectors.EVENT_READ
            if to_upstream or up_want_write_for_read:
                up_events |= selectors.EVENT_WRITE

            if not cli_events and not up_events:
                break

            for sock, ev in ((client_tls, cli_events), (upstream_tls, up_events)):
                try:
                    sel.unregister(sock)
                except (KeyError, ValueError):
                    pass
                if ev:
                    sel.register(sock, ev)

            wait_timeout = 0.0 if made_progress else min(1.0, remaining)
            ready = sel.select(timeout=wait_timeout)
            if not ready and not made_progress:
                continue

            for key, mask in ready:
                sock = key.fileobj
                if sock is client_tls:
                    if (mask & selectors.EVENT_READ) or cli_want_write_for_read:
                        if not client_eof and len(to_upstream) < max_buf:
                            cli_want_write_for_read = False
                            try:
                                chunk = client_tls.recv(65536)
                                if not chunk:
                                    client_eof = True
                                else:
                                    to_upstream.extend(chunk)
                                last_activity = time.monotonic()
                            except ssl.SSLWantReadError:
                                pass
                            except ssl.SSLWantWriteError:
                                cli_want_write_for_read = True
                            except BlockingIOError:
                                pass
                            except OSError:
                                client_eof = True
                    if (mask & selectors.EVENT_WRITE) or (cli_want_read_for_write and (mask & selectors.EVENT_READ)):
                        if to_client:
                            cli_want_read_for_write = False
                            try:
                                sent = client_tls.send(to_client)
                                if sent > 0:
                                    del to_client[:sent]
                                    last_activity = time.monotonic()
                            except ssl.SSLWantWriteError:
                                pass
                            except ssl.SSLWantReadError:
                                cli_want_read_for_write = True
                            except BlockingIOError:
                                pass
                            except OSError:
                                return
                elif sock is upstream_tls:
                    if (mask & selectors.EVENT_READ) or up_want_write_for_read:
                        if not upstream_eof and len(to_client) < max_buf:
                            up_want_write_for_read = False
                            try:
                                chunk = upstream_tls.recv(65536)
                                if not chunk:
                                    upstream_eof = True
                                else:
                                    to_client.extend(chunk)
                                last_activity = time.monotonic()
                            except ssl.SSLWantReadError:
                                pass
                            except ssl.SSLWantWriteError:
                                up_want_write_for_read = True
                            except BlockingIOError:
                                pass
                            except OSError:
                                upstream_eof = True
                    if (mask & selectors.EVENT_WRITE) or (up_want_read_for_write and (mask & selectors.EVENT_READ)):
                        if to_upstream:
                            up_want_read_for_write = False
                            try:
                                sent = upstream_tls.send(to_upstream)
                                if sent > 0:
                                    del to_upstream[:sent]
                                    last_activity = time.monotonic()
                            except ssl.SSLWantWriteError:
                                pass
                            except ssl.SSLWantReadError:
                                up_want_read_for_write = True
                            except BlockingIOError:
                                pass
                            except OSError:
                                return
    finally:
        sel.close()
        for sock, orig_to in ((client_tls, orig_cli_timeout), (upstream_tls, orig_up_timeout)):
            try:
                sock.settimeout(orig_to)
            except OSError:
                pass


def _forward_websocket_upgrade(
    client_tls: socket.socket,
    host: str,
    target: str,
    headers: dict[str, str],
    initial_body: bytes,
    *,
    upstream_ip: str = "",
    upstream_port: int = 443,
    proxy_url: str = "",
    dns_resolver: Callable[[str], str] | None = None,
    allow_doh: bool = True,
    ssl_context: ssl.SSLContext | None = None,
    ignore_proxy_ports: tuple[int, ...] | set[int] = (1086, 8443),
) -> tuple[int, str, str]:
    """Relay a WebSocket HTTP Upgrade request transparently over a bypassed upstream TLS socket."""
    upstream_tls, via, connect_target = open_upstream_tls_socket(
        host,
        upstream_port,
        upstream_ip=upstream_ip,
        proxy_url=proxy_url,
        timeout=20.0,
        dns_resolver=dns_resolver,
        allow_doh=allow_doh,
        ssl_context=ssl_context,
        ignore_proxy_ports=ignore_proxy_ports,
    )
    try:
        req_lines = [f"GET {target} HTTP/1.1"]
        for k, v in headers.items():
            kl = k.lower()
            if kl == "host":
                continue
            out_k = "-".join(part.capitalize() for part in k.split("-"))
            req_lines.append(f"{out_k}: {v}")
        req_lines.append(f"Host: {host}")
        raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace") + initial_body
        upstream_tls.sendall(raw_req)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = upstream_tls.recv(65536)
            if not chunk:
                return 502, via, connect_target
            buf.extend(chunk)
            if len(buf) > 1024 * 1024:
                return 502, via, connect_target

        hdr_part, rest = bytes(buf).split(b"\r\n\r\n", 1)
        hdr_lines = hdr_part.decode("iso-8859-1", errors="replace").split("\r\n")
        first_line = hdr_lines[0] if hdr_lines else ""
        parts = first_line.split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 502

        client_tls.sendall(hdr_part + b"\r\n\r\n" + rest)
        if status == 101:
            _relay_tls_sockets(client_tls, upstream_tls, idle_timeout=300.0)
        elif status not in (204, 304) and not (100 <= status < 200):
            resp_hdrs: dict[str, str] = {}
            for ln in hdr_lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            te = resp_hdrs.get("transfer-encoding", "").lower()
            if "chunked" in te:
                chunk_buf = bytearray(rest)
                while not _is_chunked_complete(bytes(chunk_buf)):
                    more = upstream_tls.recv(65536)
                    if not more:
                        break
                    chunk_buf.extend(more)
                    client_tls.sendall(more)
            elif "content-length" in resp_hdrs:
                try:
                    expected = max(0, int(resp_hdrs["content-length"]))
                except ValueError:
                    expected = 0
                forwarded = len(rest)
                while forwarded < expected:
                    more = upstream_tls.recv(min(65536, expected - forwarded))
                    if not more:
                        break
                    client_tls.sendall(more)
                    forwarded += len(more)
            else:
                while True:
                    more = upstream_tls.recv(65536)
                    if not more:
                        break
                    client_tls.sendall(more)
        return status, via, connect_target
    finally:
        upstream_tls.close()


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


class SplitTLSServer:
    """Loopback TLS-terminating bridge for target_hosts (:8443)."""

    def __init__(
        self,
        config: SkydivingConfig,
        *,
        host: str = "127.0.0.1",
        port: int | None = None,
        ca_cert_path: Path | None = None,
        realtime_opener: Callable[[str, bytes, dict[str, str]], tuple[int, str, bytes]] | None = None,
        bridge: Any | None = None,
        passthrough_fn: Callable[[str, str, str, dict[str, str], bytes], tuple[int, str, bytes, str]] | None = None,
        reload_fn: Callable[[], None] | None = None,
        env_loader: Callable[[], Mapping[str, str]] | None = None,
        log_fn: Callable[[str], None] | None = None,
        dns_resolver: Callable[[str], str] | None = None,
        proxy_url: str = "",
        warm_dns: bool = True,
    ) -> None:
        self.config = config
        self.host = host
        self.port = config.server.split_tls_port if port is None else port
        self.ca_cert_path = Path(ca_cert_path or config.routing.ca_cert_path).expanduser()
        self.realtime_opener = realtime_opener
        self.bridge = bridge
        self.passthrough_fn = passthrough_fn
        self.reload_fn = reload_fn
        self.env_loader = env_loader
        self.log_fn = log_fn
        self.dns_resolver = dns_resolver
        self.proxy_url = proxy_url
        self.warm_dns = warm_dns
        self._ctx_cache: dict[str, ssl.SSLContext] = {}
        self._ctx_lock = threading.Lock()
        self._server: _ThreadedTCPServer | None = None
        self._thread: threading.Thread | None = None

    def _get_ssl_context(self, server_name: str | None) -> ssl.SSLContext:
        default_host = self.config.server.target_hosts[0] if self.config.server.target_hosts else "chatgpt.com"
        target = (server_name or default_host).strip().lower().rstrip(".")
        if not target or _is_ip_literal(target):
            target = default_host.strip().lower().rstrip(".")
        with self._ctx_lock:
            if target not in self._ctx_cache:
                self._ctx_cache[target] = create_ssl_context_for_host(target, self.ca_cert_path)
            return self._ctx_cache[target]

    def _warm_dns_cache(self) -> None:
        for th in self.config.server.target_hosts:
            try:
                ip = resolve_real_ip(th, timeout=2.5)
                if ip and is_public_ip(ip):
                    _emit_log(self.log_fn, f"[Split-TLS] pre-resolved public IP for {th}: {ip}")
                else:
                    _emit_log(self.log_fn, f"[Split-TLS] warning: could not pre-resolve verified public IP for {th}")
            except Exception as exc:
                _emit_log(self.log_fn, f"[Split-TLS] DNS warm-up failed for {th}: {exc}")

    def start(self) -> int:
        default_host = self.config.server.target_hosts[0] if self.config.server.target_hosts else "chatgpt.com"
        base_ctx = self._get_ssl_context(default_host)

        def _sni_callback(ssl_sock: ssl.SSLSocket, server_name: str | None, _orig: ssl.SSLContext) -> None:
            if not server_name or _is_ip_literal(server_name):
                return
            try:
                ssl_sock.context = self._get_ssl_context(server_name)
            except Exception as exc:
                _emit_log(self.log_fn, f"[Split-TLS] SNI context error for {server_name!r}: {exc}")

        base_ctx.sni_callback = _sni_callback
        bridge = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                peer = self.client_address[0] if self.client_address else "?"
                # Peek 1 byte before TLS handshake so 0-byte TCP health probes
                # (e.g. probe_tcp_port / menubar checks) close silently without EOF log spam.
                self.request.settimeout(2.0)
                try:
                    peeked = self.request.recv(1, socket.MSG_PEEK)
                except (TimeoutError, socket.timeout, OSError):
                    return
                if not peeked:
                    return

                self.request.settimeout(15.0)
                try:
                    tls_conn = base_ctx.wrap_socket(self.request, server_side=True)
                except (ssl.SSLError, OSError) as exc:
                    _emit_log(bridge.log_fn, f"[Split-TLS] TLS handshake failed from {peer}: {exc}")
                    return

                max_requests = 100
                leftover = bytearray()
                with tls_conn:
                    for req_idx in range(max_requests):
                        tls_conn.settimeout(30.0)
                        t0 = time.monotonic()
                        req_host = default_host
                        target = ""
                        method = ""
                        try:
                            req = _read_http_request(tls_conn, leftover=leftover)
                        except (TimeoutError, socket.timeout, ConnectionResetError, BrokenPipeError, EOFError, ssl.SSLEOFError):
                            if req_idx > 0:
                                return
                            return
                        except (ssl.SSLError, OSError) as exc:
                            if req_idx == 0:
                                _emit_log(bridge.log_fn, f"[Split-TLS] ERROR reading request from {peer}: {exc}")
                            return
                        if req is None:
                            return
                        # Start latency measurement after receiving the request so keep-alive idle time is not counted.
                        t0 = time.monotonic()

                        method, target, ver, headers, body = req
                        req_host = headers.get("host", default_host).split(":", 1)[0].strip().lower() or default_host
                        if _is_ip_literal(req_host):
                            req_host = default_host
                        path_only = urllib.parse.urlsplit(target).path
                        want_keep_alive = _client_wants_keep_alive(ver, headers) and (req_idx + 1 < max_requests)

                        try:
                            if is_intercepted_path(target):
                                if bridge.reload_fn is not None:
                                    bridge.reload_fn()
                                live_env = bridge.env_loader() if bridge.env_loader is not None else None
                                st, reason, resp_body, ct, extra_hdrs = _handle_skydive_request_full(
                                    bridge.config, method, target, headers, body,
                                    env=live_env,
                                    realtime_opener=bridge.realtime_opener,
                                    bridge=bridge.bridge,
                                    log_fn=bridge.log_fn,
                                )
                                _send_http_response(
                                    tls_conn, st, reason, resp_body, ct,
                                    extra_headers=extra_hdrs, is_head=(method == "HEAD"),
                                    keep_alive=want_keep_alive,
                                )
                                dt_ms = int((time.monotonic() - t0) * 1000)
                                _emit_log(
                                    bridge.log_fn,
                                    f"[Split-TLS] INTERCEPT {method} {req_host}{path_only} -> {st} ({dt_ms}ms)",
                                )
                                if want_keep_alive:
                                    continue
                                return

                            self_ports = (bridge.config.server.socks5_port, bridge.port or bridge.config.server.split_tls_port)
                            # Non-intercepted path: WebSocket Upgrade tunnel (always closes after tunnel ends)
                            if headers.get("upgrade", "").lower() == "websocket" and bridge.passthrough_fn is None:
                                try:
                                    st, via, conn_ip = _forward_websocket_upgrade(
                                        tls_conn, req_host, target, headers, body,
                                        proxy_url=bridge.proxy_url,
                                        dns_resolver=bridge.dns_resolver,
                                        ignore_proxy_ports=self_ports,
                                    )
                                    dt_ms = int((time.monotonic() - t0) * 1000)
                                    _emit_log(
                                        bridge.log_fn,
                                        f"[Split-TLS] WS-PASSTHROUGH {req_host}{path_only} -> {st} via={via} dst={conn_ip} ({dt_ms}ms)",
                                    )
                                except Exception as exc:
                                    _emit_log(bridge.log_fn, f"[Split-TLS] WS-PASSTHROUGH ERROR {req_host}{path_only}: {exc}")
                                    try:
                                        _st, _r, _b, _c = _json_response(502, "Bad Gateway", {"error": {"code": "websocket_passthrough_failed", "message": redact_text(str(exc))}})
                                        _send_http_response(tls_conn, _st, _r, _b, _c)
                                    except OSError:
                                        pass
                                return

                            if bridge.passthrough_fn is not None:
                                st, reason, resp_body, ct = bridge.passthrough_fn(req_host, method, target, headers, body)
                                _send_http_response(
                                    tls_conn, st, reason, resp_body, ct,
                                    is_head=(method == "HEAD"),
                                    keep_alive=want_keep_alive,
                                )
                                dt_ms = int((time.monotonic() - t0) * 1000)
                                _emit_log(
                                    bridge.log_fn,
                                    f"[Split-TLS] PASSTHROUGH(fn) {method} {req_host}{path_only} -> {st} ({dt_ms}ms)",
                                )
                                if want_keep_alive:
                                    continue
                                return

                            st, reason, resp_body, ct, resp_hdrs, via, conn_ip, streamed = forward_passthrough_https_ex(
                                req_host, method, target, headers, body,
                                proxy_url=bridge.proxy_url,
                                dns_resolver=bridge.dns_resolver,
                                stream_to=tls_conn,
                                ignore_proxy_ports=self_ports,
                            )
                            if not streamed:
                                _send_http_response(
                                    tls_conn, st, reason, resp_body, ct,
                                    extra_headers=resp_hdrs, is_head=(method == "HEAD"),
                                    keep_alive=want_keep_alive,
                                )
                            dt_ms = int((time.monotonic() - t0) * 1000)
                            _emit_log(
                                bridge.log_fn,
                                f"[Split-TLS] PASSTHROUGH {method} {req_host}{path_only} -> {st} via={via} dst={conn_ip} ({dt_ms}ms){' [SSE]' if streamed else ''}",
                            )
                            if not streamed and want_keep_alive:
                                continue
                            return
                        except (ssl.SSLError, OSError) as exc:
                            _emit_log(bridge.log_fn, f"[Split-TLS] ERROR {method} {req_host}{urllib.parse.urlsplit(target).path}: {exc}")
                            try:
                                _st, _r, _b, _c = _json_response(502, "Bad Gateway", {
                                    "error": {"code": "upstream_error", "message": redact_text(str(exc))},
                                })
                                _send_http_response(tls_conn, _st, _r, _b, _c)
                            except OSError:
                                pass
                            return

        self._server = _ThreadedTCPServer((self.host, self.port), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        _emit_log(
            self.log_fn,
            f"[Split-TLS] listening on {self.host}:{self.port} (targets={','.join(self.config.server.target_hosts)}, ca={self.ca_cert_path})",
        )
        if self.warm_dns and self.passthrough_fn is None:
            threading.Thread(target=self._warm_dns_cache, daemon=True).start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from sock, raising EOFError if peer closes early."""
    if n <= 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF while reading {n} bytes (got {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def _pipe_sockets(a: socket.socket, b: socket.socket) -> None:
    t_up = threading.Thread(target=_relay_one_way, args=(a, b), daemon=True)
    t_dn = threading.Thread(target=_relay_one_way, args=(b, a), daemon=True)
    t_up.start()
    t_dn.start()
    t_up.join()
    t_dn.join()


class Socks5ProxyServer:
    """Minimal RFC 1928 SOCKS5 loopback proxy routing target_hosts to Split-TLS (:8443)."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 1086,
        split_tls_host: str = "127.0.0.1",
        split_tls_port: int = 8443,
        target_hosts: tuple[str, ...] = ("chatgpt.com",),
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.split_tls_host = split_tls_host
        self.split_tls_port = split_tls_port
        self.target_hosts = tuple(h.strip().lower() for h in target_hosts if h.strip())
        self.log_fn = log_fn
        self._server: _ThreadedTCPServer | None = None
        self._thread: threading.Thread | None = None

    def _resolve_destination(self, dst_host: str, dst_port: int) -> tuple[str, int]:
        h = dst_host.strip().lower().rstrip(".")
        if dst_port == 443 and h in self.target_hosts:
            return self.split_tls_host, self.split_tls_port
        return dst_host, dst_port

    def start(self) -> int:
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                cli = self.request
                cli.settimeout(30.0)
                upstream: socket.socket | None = None
                connected = False
                try:
                    hdr = _recv_exact(cli, 2)
                    if hdr[0] != 5:
                        return
                    nmethods = hdr[1]
                    _recv_exact(cli, nmethods)
                    cli.sendall(b"\x05\x00")  # NO AUTH

                    req = _recv_exact(cli, 4)
                    if req[0] != 5 or req[1] != 1:
                        cli.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    atyp = req[3]
                    if atyp == 1:  # IPv4
                        dst_host = socket.inet_ntoa(_recv_exact(cli, 4))
                    elif atyp == 3:  # Domain
                        dlen = _recv_exact(cli, 1)[0]
                        dst_host = _recv_exact(cli, dlen).decode("utf-8", errors="ignore")
                    elif atyp == 4:  # IPv6
                        dst_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(cli, 16))
                    else:
                        return
                    dst_port = struct.unpack("!H", _recv_exact(cli, 2))[0]

                    real_host, real_port = proxy._resolve_destination(dst_host, dst_port)
                    upstream = socket.create_connection((real_host, real_port), timeout=10.0)
                    cli.settimeout(300.0)
                    upstream.settimeout(300.0)
                    cli.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    connected = True
                    _pipe_sockets(cli, upstream)
                except EOFError:
                    return
                except OSError as exc:
                    _emit_log(proxy.log_fn, f"[SOCKS5] error: {exc}")
                    if not connected:
                        try:
                            cli.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                        except OSError:
                            pass
                finally:
                    if upstream is not None:
                        upstream.close()

        self._server = _ThreadedTCPServer((self.host, self.port), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        _emit_log(self.log_fn, f"[SOCKS5] listening on {self.host}:{self.port} -> Split-TLS {self.split_tls_host}:{self.split_tls_port}")
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
