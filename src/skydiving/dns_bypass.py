"""Pure-stdlib /etc/hosts-bypassing DNS resolver & system HTTPS proxy detection."""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Callable

from .platform_ops import normalize_platform

DEFAULT_PUBLIC_DNS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "223.5.5.5")
_DOH_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("1.1.1.1", "/dns-query?name={name}&type=A"),
    ("223.5.5.5", "/resolve?name={name}&type=A"),
)

_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[str, tuple[float, list[str]]] = {}
_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")


def is_fake_ip(value: str) -> bool:
    """Return True if value is in the RFC 2544 / proxy Fake-IP range (198.18.0.0/15)."""
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address) and ip in _FAKE_IP_NET


def is_non_loopback_ip(value: str) -> bool:
    """Return True if value is a valid IPv4/IPv6 address that is neither loopback nor unspecified."""
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def clear_dns_cache() -> None:
    with _CACHE_LOCK:
        _DNS_CACHE.clear()


def _parse_upstream_ip_override(host: str, env: Mapping[str, str] | None = None) -> str:
    raw = (os.environ if env is None else env).get("SKYDIVING_UPSTREAM_IP", "").strip()
    if not raw:
        return ""
    target = host.strip().lower().rstrip(".")
    if "=" in raw:
        for pair in raw.split(","):
            if "=" not in pair:
                continue
            k, v = pair.split("=", 1)
            if k.strip().lower().rstrip(".") == target and is_non_loopback_ip(v.strip()):
                return v.strip()
        return ""
    return raw if is_non_loopback_ip(raw) else ""


def _encode_dns_name(hostname: str) -> bytes:
    parts = hostname.strip().rstrip(".").split(".")
    out = bytearray()
    for part in parts:
        encoded = part.encode("idna")
        if not encoded or len(encoded) > 63:
            raise ValueError(f"invalid DNS label in {hostname!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_offset = offset
    seen_offsets: set[int] = set()
    cur = offset
    while cur < len(packet):
        if cur in seen_offsets:
            raise ValueError("DNS compression pointer loop")
        seen_offsets.add(cur)
        length = packet[cur]
        if length == 0:
            if not jumped:
                end_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[cur + 1]
            if not jumped:
                end_offset = cur + 2
                jumped = True
            cur = ptr
            continue
        cur += 1
        if cur + length > len(packet):
            raise ValueError("truncated DNS label")
        labels.append(packet[cur : cur + length].decode("ascii", errors="ignore"))
        cur += length
    return ".".join(labels), end_offset


def build_dns_query(hostname: str, *, qtype: int = 1, tx_id: int | None = None) -> tuple[int, bytes]:
    """Build a minimal RFC 1035 recursive DNS query packet."""
    tid = random.randint(0, 0xFFFF) if tx_id is None else (tx_id & 0xFFFF)
    # RD=1 (recursion desired), QDCOUNT=1
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(hostname) + struct.pack("!HH", qtype, 1)  # IN class
    return tid, header + question


def parse_dns_response(packet: bytes, *, expected_tx_id: int | None = None) -> tuple[list[str], int]:
    """Parse RFC 1035 DNS response returning (non_loopback_ipv4_or_v6_list, min_ttl)."""
    if len(packet) < 12:
        raise ValueError("DNS response too short")
    tid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if expected_tx_id is not None and tid != (expected_tx_id & 0xFFFF):
        raise ValueError("DNS transaction ID mismatch")
    rcode = flags & 0x000F
    if rcode != 0 or ancount == 0:
        return [], 0

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(packet, pos)
        pos += 4

    ips: list[str] = []
    ttls: list[int] = []
    for _ in range(ancount):
        if pos >= len(packet):
            break
        _, pos = _decode_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        rdata = packet[pos : pos + rdlength]
        pos += rdlength
        if rclass != 1 or len(rdata) != rdlength:
            continue
        if rtype == 1 and rdlength == 4:
            ip_str = socket.inet_ntop(socket.AF_INET, rdata)
            if is_non_loopback_ip(ip_str) and ip_str not in ips:
                ips.append(ip_str)
                ttls.append(max(0, ttl))
        elif rtype == 28 and rdlength == 16:
            ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
            if is_non_loopback_ip(ip_str) and ip_str not in ips:
                ips.append(ip_str)
                ttls.append(max(0, ttl))
        # CNAME (rtype == 5) is naturally skipped while subsequent A/AAAA answers are collected.

    return ips, (min(ttls) if ttls else 60)


def read_nameservers(platform_name: str | None = None) -> list[str]:
    """Read non-loopback DNS servers from /etc/resolv.conf (and macOS scutil --dns), plus public fallbacks."""
    plat = normalize_platform(platform_name)
    servers: list[str] = []

    def _add(addr: str) -> None:
        s = addr.strip()
        if s and is_non_loopback_ip(s) and s not in servers:
            servers.append(s)

    resolv = Path("/etc/resolv.conf")
    if resolv.is_file():
        try:
            for ln in resolv.read_text(encoding="utf-8", errors="replace").splitlines():
                st = ln.strip()
                if st.startswith("nameserver"):
                    parts = st.split()
                    if len(parts) >= 2:
                        _add(parts[1])
        except OSError:
            pass

    if plat == "darwin":
        try:
            res = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, timeout=2.0)
            if res.returncode == 0:
                for m in re.finditer(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F:.]+)", res.stdout):
                    _add(m.group(1))
        except Exception:
            pass

    for fallback in DEFAULT_PUBLIC_DNS:
        _add(fallback)
    return servers


def _query_udp_dns(hostname: str, server: str, *, qtype: int = 1, timeout: float = 2.0) -> tuple[list[str], int]:
    tx_id, query = build_dns_query(hostname, qtype=qtype)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, 53))
        resp, _ = sock.recvfrom(4096)
    return parse_dns_response(resp, expected_tx_id=tx_id)


def _query_udp_dns_port(hostname: str, server: str, port: int, *, qtype: int = 1, timeout: float = 2.0) -> tuple[list[str], int]:
    tx_id, query = build_dns_query(hostname, qtype=qtype)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (server, port))
        resp, _ = sock.recvfrom(4096)
    return parse_dns_response(resp, expected_tx_id=tx_id)


def _query_doh_json(hostname: str, *, timeout: float = 3.0) -> tuple[list[str], int]:
    """Query DNS-over-HTTPS JSON directly by IP (bypasses /etc/hosts even if UDP/53 is blocked)."""
    import http.client

    ctx = ssl.create_default_context()
    qname = urllib.parse.quote(hostname, safe=".-")
    for ip, path_tmpl in _DOH_ENDPOINTS:
        try:
            raw = socket.create_connection((ip, 443), timeout=timeout)
            try:
                tls = ctx.wrap_socket(raw, server_hostname=ip)
            except Exception:
                raw.close()
                continue
            conn = http.client.HTTPConnection(ip, 443, timeout=timeout)
            conn.sock = tls
            try:
                conn.request(
                    "GET",
                    path_tmpl.format(name=qname),
                    headers={"Host": ip, "Accept": "application/dns-json"},
                )
                resp = conn.getresponse()
                if resp.status != 200:
                    continue
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                ips: list[str] = []
                ttls: list[int] = []
                for ans in data.get("Answer") or []:
                    if not isinstance(ans, dict):
                        continue
                    if ans.get("type") in (1, 28):
                        cand = str(ans.get("data", "")).strip()
                        if is_non_loopback_ip(cand) and cand not in ips:
                            ips.append(cand)
                            try:
                                ttls.append(max(0, int(ans.get("TTL", 60))))
                            except (ValueError, TypeError):
                                ttls.append(60)
                if ips:
                    return ips, (min(ttls) if ttls else 60)
            finally:
                conn.close()
        except Exception:
            continue
    return [], 0


def resolve_real_ips(
    host: str,
    *,
    dns_servers: list[tuple[str, int]] | list[str] | None = None,
    allow_doh: bool = True,
    allow_system_fallback: bool = True,
    timeout: float = 2.0,
    use_cache: bool = True,
    env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> list[str]:
    """Resolve non-loopback real IP(s) for host, bypassing /etc/hosts."""
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return []
    if is_non_loopback_ip(clean):
        return [clean]

    override = _parse_upstream_ip_override(clean, env=env)
    if override:
        return [override]

    now = time.monotonic()
    if use_cache:
        with _CACHE_LOCK:
            cached = _DNS_CACHE.get(clean)
            if cached and cached[0] > now and cached[1]:
                return list(cached[1])

    def _store(ips: list[str], ttl: int) -> list[str]:
        if use_cache and ips:
            clamped = max(30, min(300, int(ttl or 60)))
            with _CACHE_LOCK:
                _DNS_CACHE[clean] = (time.monotonic() + clamped, list(ips))
        return ips

    targets: list[tuple[str, int]] = []
    if dns_servers is not None:
        for item in dns_servers:
            if isinstance(item, tuple):
                targets.append((str(item[0]), int(item[1])))
            else:
                targets.append((str(item), 53))
    else:
        targets = [(ns, 53) for ns in read_nameservers(platform_name)]

    fake_fallback: tuple[list[str], int] | None = None

    def _pick_or_defer(ips: list[str], ttl: int) -> list[str] | None:
        nonlocal fake_fallback
        if not ips:
            return None
        real = [ip for ip in ips if not is_fake_ip(ip)]
        if real:
            return _store(real, ttl)
        if fake_fallback is None:
            fake_fallback = (list(ips), ttl)
        return None

    for srv, port in targets:
        try:
            ips, ttl = _query_udp_dns_port(clean, srv, port, qtype=1, timeout=timeout)
            chosen = _pick_or_defer(ips, ttl)
            if chosen:
                return chosen
        except OSError:
            continue
        except ValueError:
            continue

    if allow_doh:
        try:
            ips, ttl = _query_doh_json(clean, timeout=min(3.0, max(1.0, timeout)))
            chosen = _pick_or_defer(ips, ttl)
            if chosen:
                return chosen
        except Exception:
            pass

    if allow_system_fallback:
        try:
            infos = socket.getaddrinfo(clean, 443, type=socket.SOCK_STREAM)
            ips = []
            for info in infos:
                addr = str(info[4][0])
                if is_non_loopback_ip(addr) and addr not in ips:
                    ips.append(addr)
            chosen = _pick_or_defer(ips, 60)
            if chosen:
                return chosen
        except OSError:
            pass

    if fake_fallback is not None:
        return _store(fake_fallback[0], fake_fallback[1])

    return []


def resolve_real_ip(host: str, **kwargs: Any) -> str:
    ips = resolve_real_ips(host, **kwargs)
    return ips[0] if ips else ""


def _host_matches_no_proxy(host: str, no_proxy: str) -> bool:
    if not no_proxy:
        return False
    h = host.strip().lower().rstrip(".")
    for raw in no_proxy.split(","):
        pat = raw.strip().lower()
        if not pat:
            continue
        if pat == "*":
            return True
        pat_clean = pat.lstrip(".")
        if h == pat_clean or h.endswith("." + pat_clean):
            return True
    return False


def _parse_proxy_url(raw: str) -> tuple[str, str, int] | None:
    s = (raw or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    p = urllib.parse.urlsplit(s)
    scheme = p.scheme.lower()
    if scheme not in ("http", "https", "socks5", "socks5h"):
        return None
    if not p.hostname:
        return None
    default_port = 1080 if scheme.startswith("socks5") else (443 if scheme == "https" else 80)
    try:
        port = int(p.port or default_port)
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    return ("socks5" if scheme.startswith("socks5") else "http"), p.hostname, port


def detect_https_proxy(
    target_host: str = "",
    *,
    env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> tuple[str, str, int] | None:
    """Detect upstream HTTP/SOCKS5 proxy from env vars or macOS scutil --proxy."""
    src = os.environ if env is None else env
    no_proxy = src.get("NO_PROXY") or src.get("no_proxy") or ""
    if target_host and (is_loopback_host(target_host) or _host_matches_no_proxy(target_host, no_proxy)):
        return None

    for var in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        raw = src.get(var, "").strip()
        parsed = _parse_proxy_url(raw)
        if parsed is not None:
            return parsed

    plat = normalize_platform(platform_name)
    if plat == "darwin":
        try:
            res = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=2.0)
            if res.returncode == 0:
                kv: dict[str, str] = {}
                for ln in res.stdout.splitlines():
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        kv[k.strip()] = v.strip()
                if kv.get("HTTPSEnable") == "1" and kv.get("HTTPSProxy") and kv.get("HTTPSPort"):
                    return "http", kv["HTTPSProxy"], int(kv["HTTPSPort"])
                if kv.get("SOCKSEnable") == "1" and kv.get("SOCKSProxy") and kv.get("SOCKSPort"):
                    return "socks5", kv["SOCKSProxy"], int(kv["SOCKSPort"])
                if kv.get("HTTPEnable") == "1" and kv.get("HTTPProxy") and kv.get("HTTPPort"):
                    return "http", kv["HTTPProxy"], int(kv["HTTPPort"])
        except Exception:
            pass
    return None


def _open_http_connect_tunnel(proxy_host: str, proxy_port: int, dst_host: str, dst_port: int, *, host_hdr: str, timeout: float) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        req = (
            f"CONNECT {dst_host}:{dst_port} HTTP/1.1\r\n"
            f"Host: {host_hdr}:{dst_port}\r\n"
            f"Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("iso-8859-1")
        sock.sendall(req)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("proxy closed connection during CONNECT")
            buf.extend(chunk)
            if len(buf) > 65536:
                raise OSError("proxy CONNECT response header too large")
        first_line = bytes(buf).split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        parts = first_line.split(" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if not (200 <= code < 300):
            raise OSError(f"proxy CONNECT failed: {first_line}")
        return sock
    except Exception:
        sock.close()
        raise


def _open_socks5_tunnel(proxy_host: str, proxy_port: int, dst_host: str, dst_port: int, *, timeout: float) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        hdr = sock.recv(2)
        if hdr != b"\x05\x00":
            raise OSError("SOCKS5 proxy auth/greeting rejected")
        try:
            ip = ipaddress.ip_address(dst_host)
            if ip.version == 4:
                addr_bytes = b"\x01" + ip.packed
            else:
                addr_bytes = b"\x04" + ip.packed
        except ValueError:
            db = dst_host.encode("idna")
            addr_bytes = b"\x03" + bytes([len(db)]) + db
        sock.sendall(b"\x05\x01\x00" + addr_bytes + struct.pack("!H", dst_port))
        reply = sock.recv(4)
        if len(reply) < 4 or reply[1] != 0:
            raise OSError(f"SOCKS5 CONNECT failed (rep={reply[1] if len(reply) >= 2 else 'eof'})")
        atyp = reply[3]
        to_read = 4 if atyp == 1 else (16 if atyp == 4 else (sock.recv(1)[0] if atyp == 3 else 0))
        if to_read + 2 > 0:
            rem = to_read + 2
            while rem > 0:
                chunk = sock.recv(rem)
                if not chunk:
                    break
                rem -= len(chunk)
        return sock
    except Exception:
        sock.close()
        raise


class PassthroughLoopError(RuntimeError):
    """Raised when non-loopback upstream IP cannot be resolved without hitting /etc/hosts loop."""


def open_upstream_tls_socket(
    host: str,
    port: int = 443,
    *,
    upstream_ip: str = "",
    proxy: tuple[str, str, int] | None = None,
    proxy_url: str = "",
    timeout: float = 20.0,
    dns_resolver: Callable[[str], str] | None = None,
    allow_doh: bool = True,
    env: Mapping[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[ssl.SSLSocket, str, str]:
    """Open TLS socket to real upstream bypassing /etc/hosts loops (supports HTTP/SOCKS5 proxy).

    Returns (tls_socket, via_description, connect_target).
    """
    explicit_ip = upstream_ip.strip()
    if explicit_ip and not is_non_loopback_ip(explicit_ip):
        raise PassthroughLoopError(f"Configured upstream_ip '{explicit_ip}' for {host} is loopback/invalid.")

    eff_proxy = proxy
    if eff_proxy is None and proxy_url:
        eff_proxy = _parse_proxy_url(proxy_url)
    if eff_proxy is None and not explicit_ip:
        eff_proxy = detect_https_proxy(host, env=env)

    resolved_ip = explicit_ip
    if not resolved_ip:
        if dns_resolver is not None:
            cand = (dns_resolver(host) or "").strip()
            resolved_ip = cand if is_non_loopback_ip(cand) else ""
        else:
            resolved_ip = resolve_real_ip(host, allow_doh=allow_doh, timeout=min(3.0, timeout), env=env)

    if eff_proxy is not None:
        scheme, phost, pport = eff_proxy
        # When proxy itself runs locally (e.g. Clash/Surge on macOS), pass real IP in CONNECT
        # so the local proxy cannot read /etc/hosts and loop back into 127.0.0.1:443.
        use_ip_for_proxy = bool(resolved_ip and is_loopback_host(phost))
        connect_target = resolved_ip if use_ip_for_proxy else host
        if scheme == "socks5":
            raw_sock = _open_socks5_tunnel(phost, pport, connect_target, port, timeout=timeout)
        else:
            raw_sock = _open_http_connect_tunnel(phost, pport, connect_target, port, host_hdr=host, timeout=timeout)
        via = f"proxy:{scheme}://{phost}:{pport}"
    else:
        if not resolved_ip:
            raise PassthroughLoopError(
                f"Refusing passthrough loop for {host}: could not resolve a non-loopback IP bypassing /etc/hosts "
                "and no HTTPS_PROXY/system proxy was detected. Set SKYDIVING_UPSTREAM_IP or configure a proxy."
            )
        connect_target = resolved_ip
        raw_sock = socket.create_connection((connect_target, port), timeout=timeout)
        via = "direct"

    ctx = ssl_context or ssl.create_default_context()
    try:
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        return tls_sock, via, connect_target
    except Exception:
        raw_sock.close()
        raise
