"""Pure-stdlib loopback TCP transparent forwarder (e.g. 127.0.0.1/[::1]:443 -> 127.0.0.1:8443).

Used on macOS where BSD PF `rdr on lo0` does not reliably redirect locally originated
connections sent to 127.0.0.1:443 / [::1]:443. Binding strictly to loopback avoids
exposing the local Split-TLS bridge on any LAN/external interface.
"""

from __future__ import annotations

import ctypes
import errno
import ipaddress
import json
import os
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .dns_bypass import open_upstream_tcp_socket
from .platform_ops import restore_user_ownership

_RELAY_CHUNK = 65536
_RELAY_TIMEOUT = 300.0
_FIRST_BYTE_TIMEOUT = 2.0

# macOS <sys/proc_info.h> constants for libSystem.B.dylib local TCP socket owner lookup
PROC_ALL_PIDS = 1
PROC_PIDLISTFDS = 1
PROX_FDTYPE_SOCKET = 2
PROC_PIDFDSOCKETINFO = 3
PROC_PIDPATHINFO_MAXSIZE = 4096
SOCKET_FDINFO_SIZE = 792
OFFSET_SOI_PROTOCOL = 180
OFFSET_SOI_KIND = 256
OFFSET_INSI_FPORT = 264
OFFSET_INSI_LPORT = 268
IPPROTO_TCP = 6
SOCKINFO_TCP = 2

DEFAULT_INTERCEPT_PROCESSES: tuple[str, ...] = ("Skydive",)

_DARWIN_LIBPROC_LOCK = threading.Lock()
_DARWIN_LIBPROC_HANDLE: Any = None
_DARWIN_LIBPROC_FAILED = False
_LAST_MATCHED_PID_LOCK = threading.Lock()
_LAST_MATCHED_OWNER: tuple[int, str] | None = None


def _get_darwin_libproc() -> Any | None:
    """Load and bind libSystem.B.dylib proc_* functions on macOS (cached)."""
    global _DARWIN_LIBPROC_HANDLE, _DARWIN_LIBPROC_FAILED
    if sys.platform != "darwin":
        return None
    with _DARWIN_LIBPROC_LOCK:
        if _DARWIN_LIBPROC_FAILED:
            return None
        if _DARWIN_LIBPROC_HANDLE is not None:
            return _DARWIN_LIBPROC_HANDLE
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
            lib.proc_listpids.restype = ctypes.c_int
            lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
            lib.proc_pidinfo.restype = ctypes.c_int
            lib.proc_pidfdinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
            lib.proc_pidfdinfo.restype = ctypes.c_int
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int
            _DARWIN_LIBPROC_HANDLE = lib
            return lib
        except Exception:
            _DARWIN_LIBPROC_FAILED = True
            return None


def _darwin_pid_path(lib: Any, pid: int) -> str:
    buf = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
    ret = lib.proc_pidpath(int(pid), buf, PROC_PIDPATHINFO_MAXSIZE)
    if ret <= 0:
        return ""
    return buf.value.decode("utf-8", errors="replace")


def _darwin_pid_owns_tcp_connection(lib: Any, pid: int, client_port: int, listener_port: int) -> bool:
    """Return True if pid has an open TCP socket with lport==client_port and fport==listener_port."""
    if pid <= 0:
        return False
    needed = lib.proc_pidinfo(int(pid), PROC_PIDLISTFDS, 0, None, 0)
    if needed <= 0:
        return False
    buf_size = max(needed * 2, 1024)
    fd_buf = ctypes.create_string_buffer(buf_size)
    ret = lib.proc_pidinfo(int(pid), PROC_PIDLISTFDS, 0, fd_buf, buf_size)
    if ret <= 0:
        return False

    raw_fds = fd_buf.raw[:ret]
    entry_size = 8  # struct proc_fdinfo { int32_t proc_fd; uint32_t proc_fdtype; }
    sock_buf = ctypes.create_string_buffer(SOCKET_FDINFO_SIZE)
    for off in range(0, len(raw_fds) - entry_size + 1, entry_size):
        fd, fdtype = struct.unpack_from("<iI", raw_fds, off)
        if fdtype != PROX_FDTYPE_SOCKET:
            continue
        sret = lib.proc_pidfdinfo(int(pid), int(fd), PROC_PIDFDSOCKETINFO, sock_buf, SOCKET_FDINFO_SIZE)
        if sret < OFFSET_INSI_LPORT + 4:
            continue
        sraw = sock_buf.raw
        soi_protocol = struct.unpack_from("<i", sraw, OFFSET_SOI_PROTOCOL)[0]
        if soi_protocol != IPPROTO_TCP:
            continue
        soi_kind = struct.unpack_from("<i", sraw, OFFSET_SOI_KIND)[0]
        if soi_kind != SOCKINFO_TCP:
            continue
        fport_net = struct.unpack_from("<i", sraw, OFFSET_INSI_FPORT)[0] & 0xFFFF
        lport_net = struct.unpack_from("<i", sraw, OFFSET_INSI_LPORT)[0] & 0xFFFF
        if socket.ntohs(lport_net) == client_port and socket.ntohs(fport_net) == listener_port:
            return True
    return False


def lookup_local_tcp_owner(client_port: int, listener_port: int) -> tuple[int, str] | None:
    """Look up the local macOS process (pid, exec_path) owning a loopback TCP client socket.

    Uses pure-stdlib ctypes calls into libSystem.B.dylib (`proc_listpids`, `proc_pidinfo`,
    `proc_pidfdinfo`, `proc_pidpath`) with a fast-path cache for the most recently matched PID.
    Returns None on non-macOS or if lookup fails.
    """
    global _LAST_MATCHED_OWNER
    lib = _get_darwin_libproc()
    if lib is None:
        return None
    if not (1 <= client_port <= 65535 and 1 <= listener_port <= 65535):
        return None

    self_pid = os.getpid()

    # Fast-path: check the most recently matched PID first
    with _LAST_MATCHED_PID_LOCK:
        cached = _LAST_MATCHED_OWNER
    if cached is not None:
        cached_pid, cached_path = cached
        if cached_pid != self_pid and _darwin_pid_owns_tcp_connection(lib, cached_pid, client_port, listener_port):
            live_path = _darwin_pid_path(lib, cached_pid) or cached_path
            return cached_pid, live_path

    # Full scan of all active PIDs
    try:
        needed = lib.proc_listpids(PROC_ALL_PIDS, 0, None, 0)
        if needed <= 0:
            return None
        buf_size = max(needed * 2, 4096)
        n_slots = buf_size // 4
        pid_arr = (ctypes.c_int32 * n_slots)()
        ret = lib.proc_listpids(PROC_ALL_PIDS, 0, pid_arr, buf_size)
        if ret <= 0:
            return None
        count = min(n_slots, ret // 4)
        for i in range(count):
            pid = int(pid_arr[i])
            if pid <= 0 or pid == self_pid:
                continue
            if cached is not None and pid == cached[0]:
                continue
            if _darwin_pid_owns_tcp_connection(lib, pid, client_port, listener_port):
                exec_path = _darwin_pid_path(lib, pid)
                with _LAST_MATCHED_PID_LOCK:
                    _LAST_MATCHED_OWNER = (pid, exec_path)
                return pid, exec_path
    except Exception:
        return None
    return None


def parse_intercept_processes(raw: str | tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
    """Parse a comma-separated string or iterable of process names into a normalized tuple."""
    if raw is None:
        return DEFAULT_INTERCEPT_PROCESSES
    if isinstance(raw, str):
        items = [p.strip() for p in raw.split(",") if p.strip()]
    else:
        items = [str(p).strip() for p in raw if str(p).strip()]
    return tuple(items) if items else DEFAULT_INTERCEPT_PROCESSES


def is_intercepted_owner(
    owner: tuple[int, str] | None,
    intercept_processes: tuple[str, ...] = DEFAULT_INTERCEPT_PROCESSES,
    *,
    cmdline_fn: Callable[[int], str] | None = None,
    self_pid: int | None = None,
) -> bool:
    """Return True if the owning process should be routed to Split-TLS, False for raw L4 passthrough.

    - Fail-open to Split-TLS (True) if owner is None (libproc unavailable or short-lived process).
    - Intercepts any process matching `intercept_processes` (e.g. `Skydive` or `Skydive.app`).
    - Always intercepts Skydiving's own probes (self-PID, `skydiving-menubar`, `skydiving`, and
      `python*` processes running `skydiving` doctor / e2e-check) so :443 verification passes.
    """
    if owner is None:
        return True
    pid, exec_path = owner
    cur_pid = os.getpid() if self_pid is None else self_pid
    if pid == cur_pid:
        return True

    norm_path = (exec_path or "").strip()
    basename = os.path.basename(norm_path).lower() if norm_path else ""
    path_low = norm_path.lower()

    # Always intercept Skydiving's own menubar / CLI binaries
    if "skydiving" in basename:
        return True

    # Intercept configured target processes (e.g. "Skydive" -> Skydive, SkydiveHelper, /Applications/Skydive.app/...)
    for proc_pat in intercept_processes:
        pat = proc_pat.strip().lower()
        if not pat:
            continue
        if pat in basename or f"/{pat}.app/" in path_low:
            return True

    # Intercept python* processes invoking skydiving (e.g. `python3 -m skydiving e2e-check` / `doctor`)
    if basename.startswith("python"):
        fn = _pid_command_line if cmdline_fn is None else cmdline_fn
        try:
            cmd = (fn(pid) or "").lower()
        except Exception:
            cmd = ""
        if "skydiving" in cmd:
            return True

    return False


def _extract_tls_sni(data: bytes) -> str:
    """Extract SNI hostname from a peeked TLS ClientHello record, or '' if unavailable."""
    try:
        if len(data) < 43 or data[0] != 0x16:  # TLS Handshake
            return ""
        rec_len = struct.unpack_from("!H", data, 3)[0]
        end = min(len(data), 5 + rec_len)
        pos = 5
        if pos + 4 > end or data[pos] != 0x01:  # ClientHello
            return ""
        pos += 4 + 2 + 32  # handshake header + client_version + random
        if pos >= end:
            return ""
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > end:
            return ""
        cs_len = struct.unpack_from("!H", data, pos)[0]
        pos += 2 + cs_len
        if pos >= end:
            return ""
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > end:
            return ""
        ext_total = struct.unpack_from("!H", data, pos)[0]
        pos += 2
        ext_end = min(end, pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack_from("!HH", data, pos)
            pos += 4
            if pos + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:  # server_name extension
                sni_pos = pos + 2  # skip server_name_list length
                if sni_pos + 3 <= pos + ext_len and data[sni_pos] == 0x00:
                    name_len = struct.unpack_from("!H", data, sni_pos + 1)[0]
                    name_start = sni_pos + 3
                    if name_start + name_len <= pos + ext_len:
                        host = data[name_start : name_start + name_len].decode("ascii", errors="ignore").strip().lower().rstrip(".")
                        if host:
                            try:
                                ipaddress.ip_address(host.strip("[]"))
                            except ValueError:
                                return host
            pos += ext_len
    except Exception:
        return ""
    return ""


def default_forwarder_pid_file(state_dir: str | Path) -> Path:
    return Path(state_dir).expanduser() / "forwarder.pid"


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.skydiving.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _read_pid_record(pid_file: Path) -> dict[str, Any] | None:
    if not pid_file.is_file():
        return None
    try:
        raw = pid_file.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        if raw.startswith("{"):
            data = json.loads(raw)
            return data if isinstance(data, dict) and isinstance(data.get("pid"), int) else None
        return {"pid": int(raw)}
    except Exception:
        return None


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            ERROR_ACCESS_DENIED = 5
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return ctypes.get_last_error() == ERROR_ACCESS_DENIED
            try:
                exit_code = wintypes.DWORD(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return int(exit_code.value) == STILL_ACTIVE
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists and belongs to another user (e.g. root-owned forwarder).
        return True
    except OSError:
        return False


def _win32_pid_command_line(pid: int) -> str:
    """Query a Windows process command line directly via NtQueryInformationProcess."""
    try:
        import ctypes
        from ctypes import wintypes

        class _UNICODE_STRING(ctypes.Structure):
            _fields_ = [
                ("Length", wintypes.USHORT),
                ("MaximumLength", wintypes.USHORT),
                ("Buffer", ctypes.c_void_p),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        ntdll.NtQueryInformationProcess.argtypes = [
            wintypes.HANDLE,
            wintypes.ULONG,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
        ]
        ntdll.NtQueryInformationProcess.restype = wintypes.LONG

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        PROCESS_COMMAND_LINE_INFORMATION = 60
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return ""
        try:
            buf_size = 4096
            for _ in range(3):
                buf = ctypes.create_string_buffer(buf_size)
                ret_len = wintypes.ULONG(0)
                status = ntdll.NtQueryInformationProcess(
                    handle,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf,
                    buf_size,
                    ctypes.byref(ret_len),
                )
                if status == 0:
                    us = _UNICODE_STRING.from_buffer(buf)
                    if us.Buffer and us.Length > 0:
                        return ctypes.wstring_at(us.Buffer, us.Length // 2).strip()
                    return ""
                needed = int(ret_len.value)
                if needed > buf_size and needed <= 1024 * 1024:
                    buf_size = needed
                    continue
                break
            return ""
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return ""


def _pid_command_line(pid: int) -> str:
    if os.name == "posix":
        proc_cmdline = Path(f"/proc/{pid}/cmdline")
        if proc_cmdline.is_file():
            try:
                return proc_cmdline.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            except OSError:
                pass
        try:
            res = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            if res.returncode == 0:
                return res.stdout.strip()
        except Exception:
            pass
    elif os.name == "nt":
        cmdline = _win32_pid_command_line(pid)
        if cmdline:
            return cmdline
        try:
            res = subprocess.run(
                [
                    "powershell",
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine",
                ],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            if res.returncode == 0:
                return res.stdout.strip()
        except Exception:
            pass
    return ""


def is_skydiving_forwarder_pid(pid: int) -> bool:
    """Verify pid is alive and actually belongs to Skydiving's forwarder process."""
    if not _pid_alive(pid):
        return False
    cmdline = _pid_command_line(pid).lower()
    if not cmdline:
        # Fallback if ps is unavailable/restricted: refuse only if clearly unreadable?
        # Wait: when running as non-root checking root forwarder on macOS, `ps -p` still shows command=.
        return False
    return "skydiving" in cmdline and "forwarder" in cmdline


def describe_port_owner(port: int) -> str:
    """Best-effort human-readable description of the process holding TCP port."""
    try:
        res = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if res.returncode == 0 and res.stdout.strip():
            lines = [ln.strip() for ln in res.stdout.strip().splitlines() if ln.strip()]
            if len(lines) >= 2:
                return "; ".join(lines[1:4])
    except Exception:
        pass
    return ""


def probe_tcp_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _relay_one_way(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(_RELAY_CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        if not isinstance(dst, ssl.SSLSocket):
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass


def _make_server_class(family: socket.AddressFamily) -> type[socketserver.ThreadingMixIn]:
    class _LoopbackTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        address_family = family
        # On Windows SO_REUSEADDR permits duplicate binds on the same host:port;
        # keep exclusive bind on nt so EADDRINUSE is raised deterministically.
        allow_reuse_address = os.name != "nt"
        daemon_threads = True
        request_queue_size = 128

    return _LoopbackTCPServer


class LoopbackTCPForwarder:
    """Loopback-only TCP forwarder supporting IPv4 (127.0.0.1), IPv6 (::1), and macOS per-process L4 passthrough."""

    def __init__(
        self,
        *,
        listen_port: int = 443,
        target_host: str = "127.0.0.1",
        target_port: int = 8443,
        listen_v4: str = "127.0.0.1",
        listen_v6: str | None = "::1",
        relay_timeout: float = _RELAY_TIMEOUT,
        first_byte_timeout: float = _FIRST_BYTE_TIMEOUT,
        per_process_passthrough: bool | None = None,
        intercept_processes: tuple[str, ...] | list[str] | str | None = None,
        upstream_host: str = "chatgpt.com",
        upstream_port: int = 443,
        owner_lookup_fn: Callable[[int, int], tuple[int, str] | None] | None = None,
        upstream_connector: Callable[[str, int], tuple[socket.socket, str, str]] | None = None,
        cmdline_fn: Callable[[int], str] | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.listen_port = int(listen_port)
        self.target_host = target_host
        self.target_port = int(target_port)
        self.listen_v4 = listen_v4
        self.listen_v6 = listen_v6
        self.relay_timeout = relay_timeout
        self.first_byte_timeout = first_byte_timeout
        self.per_process_passthrough = (
            (sys.platform == "darwin") if per_process_passthrough is None else bool(per_process_passthrough)
        )
        self.intercept_processes = parse_intercept_processes(intercept_processes)
        self.upstream_host = (upstream_host or "chatgpt.com").strip().lower().rstrip(".")
        self.upstream_port = int(upstream_port)
        self.owner_lookup_fn = owner_lookup_fn
        self.upstream_connector = upstream_connector
        self.cmdline_fn = cmdline_fn
        self.log_fn = log_fn
        self._servers: list[socketserver.TCPServer] = []
        self._threads: list[threading.Thread] = []
        self.bound_addrs: list[str] = []

    def _log(self, msg: str) -> None:
        if self.log_fn is not None:
            try:
                self.log_fn(msg)
            except Exception:
                pass

    def _connect_raw_upstream(self, dst_host: str) -> tuple[socket.socket, str, str]:
        if self.upstream_connector is not None:
            return self.upstream_connector(dst_host, self.upstream_port)
        return open_upstream_tcp_socket(dst_host, self.upstream_port, timeout=10.0)

    def _build_handler(self) -> type[socketserver.BaseRequestHandler]:
        fwd = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                cli: socket.socket = self.request
                upstream: socket.socket | None = None
                try:
                    cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass

                # Peek initial byte(s) before opening any upstream/Split-TLS connection.
                # Eliminates 0-byte TCP health probe (probe_tcp_port) EOF noise on :443 / :8443.
                peek_timeout = min(fwd.first_byte_timeout, fwd.relay_timeout)
                cli.settimeout(peek_timeout)
                try:
                    peeked = cli.recv(1024, socket.MSG_PEEK)
                except (TimeoutError, socket.timeout, OSError):
                    return
                if not peeked:
                    return

                cli.settimeout(fwd.relay_timeout)

                use_l4_passthrough = False
                owner_info: tuple[int, str] | None = None
                if fwd.per_process_passthrough:
                    lookup = fwd.owner_lookup_fn or lookup_local_tcp_owner
                    try:
                        client_port = int(self.client_address[1]) if self.client_address else 0
                        listener_port = int(self.server.server_address[1])
                        if client_port > 0:
                            owner_info = lookup(client_port, listener_port)
                    except Exception:
                        owner_info = None
                    use_l4_passthrough = not is_intercepted_owner(
                        owner_info,
                        fwd.intercept_processes,
                        cmdline_fn=fwd.cmdline_fn,
                    )

                if use_l4_passthrough:
                    sni_host = _extract_tls_sni(peeked)
                    dst_host = sni_host or fwd.upstream_host
                    pid_str = str(owner_info[0]) if owner_info else "?"
                    proc_name = os.path.basename(owner_info[1]) if (owner_info and owner_info[1]) else "unknown"
                    try:
                        upstream, via, connect_target = fwd._connect_raw_upstream(dst_host)
                        try:
                            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        except OSError:
                            pass
                        upstream.settimeout(fwd.relay_timeout)
                        fwd._log(
                            f"[forwarder] L4-PASSTHROUGH pid={pid_str} proc={proc_name} "
                            f"-> {dst_host}:{fwd.upstream_port} via={via} dst={connect_target}"
                        )
                    except Exception as exc:
                        fwd._log(
                            f"[forwarder] L4-PASSTHROUGH connect failed pid={pid_str} proc={proc_name} "
                            f"dst={dst_host}:{fwd.upstream_port}: {exc}"
                        )
                        return
                else:
                    try:
                        upstream = socket.create_connection((fwd.target_host, fwd.target_port), timeout=5.0)
                        try:
                            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        except OSError:
                            pass
                        upstream.settimeout(fwd.relay_timeout)
                    except OSError as exc:
                        fwd._log(f"[forwarder] connect to {fwd.target_host}:{fwd.target_port} failed: {exc}")
                        return

                try:
                    t_up = threading.Thread(target=_relay_one_way, args=(cli, upstream), daemon=True)
                    t_dn = threading.Thread(target=_relay_one_way, args=(upstream, cli), daemon=True)
                    t_up.start()
                    t_dn.start()
                    t_up.join()
                    t_dn.join()
                finally:
                    upstream.close()

        return Handler

    def start(self) -> int:
        handler = self._build_handler()
        v4_cls = _make_server_class(socket.AF_INET)
        try:
            srv_v4 = v4_cls((self.listen_v4, self.listen_port), handler)
        except OSError as exc:
            is_in_use = (
                exc.errno in (errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", 10048))
                or getattr(exc, "winerror", None) == 10048
            )
            if is_in_use:
                owner = describe_port_owner(self.listen_port)
                hint = f" (occupied by: {owner})" if owner else ""
                raise RuntimeError(
                    f"Cannot bind {self.listen_v4}:{self.listen_port}: port already in use{hint}. "
                    f"Check with: sudo lsof -nP -iTCP:{self.listen_port} -sTCP:LISTEN"
                ) from exc
            if exc.errno == errno.EACCES:
                raise RuntimeError(
                    f"Cannot bind {self.listen_v4}:{self.listen_port}: permission denied "
                    "(administrator/root privileges are required for privileged port <1024)."
                ) from exc
            raise

        actual_port = int(srv_v4.server_address[1])
        self.listen_port = actual_port
        self._servers.append(srv_v4)
        self.bound_addrs.append(f"{self.listen_v4}:{actual_port}")

        if self.listen_v6:
            v6_cls = _make_server_class(socket.AF_INET6)
            try:
                srv_v6 = v6_cls((self.listen_v6, actual_port), handler)
                self._servers.append(srv_v6)
                self.bound_addrs.append(f"[{self.listen_v6}]:{actual_port}")
            except OSError as exc:
                self._log(f"[forwarder] IPv6 loopback [{self.listen_v6}]:{actual_port} skipped: {exc}")

        for srv in self._servers:
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)

        self._log(
            f"[forwarder] listening on {', '.join(self.bound_addrs)} -> {self.target_host}:{self.target_port}"
        )
        return actual_port

    def stop(self) -> None:
        servers = list(self._servers)
        threads = list(self._threads)
        self._servers.clear()
        self._threads.clear()
        for srv in servers:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=2.0)


def forwarder_status(
    *,
    pid_file: str | Path,
    listen_port: int = 443,
    target_port: int = 8443,
) -> dict[str, Any]:
    pf = Path(pid_file).expanduser()
    rec = _read_pid_record(pf)
    v4_open = probe_tcp_port("127.0.0.1", listen_port, timeout=0.5)
    v6_open = probe_tcp_port("::1", listen_port, timeout=0.5)
    if rec is None:
        return {
            "status": "stopped",
            "running": False,
            "pid": None,
            "pid_file": str(pf),
            "listen_port": listen_port,
            "target_port": target_port,
            "port_open_v4": v4_open,
            "port_open_v6": v6_open,
            "bound_addrs": [],
            "stale_pid": False,
        }
    pid = int(rec["pid"])
    alive = _pid_alive(pid)
    verified = is_skydiving_forwarder_pid(pid) if alive else False
    rec_listen = int(rec.get("listen_port", listen_port))
    rec_target = int(rec.get("target_port", target_port))
    return {
        "status": "running" if verified else ("stale_pid" if not alive else "pid_mismatch"),
        "running": verified,
        "pid": pid,
        "pid_file": str(pf),
        "listen_port": rec_listen,
        "target_port": rec_target,
        "port_open_v4": v4_open,
        "port_open_v6": v6_open,
        "bound_addrs": list(rec.get("bound_addrs", [])),
        "stale_pid": not alive,
    }


def stop_forwarder(
    *,
    pid_file: str | Path,
    wait_seconds: float = 3.0,
) -> dict[str, Any]:
    pf = Path(pid_file).expanduser()
    rec = _read_pid_record(pf)
    if rec is None:
        return {"status": "no_pid_file", "stopped": False, "pid_file": str(pf)}
    pid = int(rec["pid"])
    if not _pid_alive(pid):
        pf.unlink(missing_ok=True)
        return {"status": "stale_pid_cleaned", "stopped": True, "pid": pid, "pid_file": str(pf)}
    if not is_skydiving_forwarder_pid(pid):
        return {
            "status": "refused_not_forwarder",
            "stopped": False,
            "pid": pid,
            "pid_file": str(pf),
            "error": f"PID {pid} is alive but does not look like a Skydiving forwarder process; refusing to kill.",
        }
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pf.unlink(missing_ok=True)
            return {"status": "stale_pid_cleaned", "stopped": True, "pid": pid, "pid_file": str(pf)}
        except PermissionError as exc:
            return {
                "status": "permission_denied",
                "stopped": False,
                "pid": pid,
                "pid_file": str(pf),
                "error": f"Administrator/root privileges required to stop forwarder PID {pid}: {exc}",
            }

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            break
        time.sleep(0.1)
    else:
        if os.name != "nt":
            sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
            try:
                os.kill(pid, sigkill)
            except OSError:
                pass
            time.sleep(0.15)

    pf.unlink(missing_ok=True)
    return {"status": "stopped", "stopped": True, "pid": pid, "pid_file": str(pf)}


def run_forwarder_foreground(
    *,
    listen_port: int = 443,
    target_port: int = 8443,
    pid_file: str | Path,
    ready_file: str | Path | None = None,
    log_file: str | Path | None = None,
    listen_v4: str = "127.0.0.1",
    listen_v6: str | None = "::1",
    per_process_passthrough: bool | None = None,
    intercept_processes: tuple[str, ...] | list[str] | str | None = None,
    upstream_host: str = "chatgpt.com",
) -> int:
    pf = Path(pid_file).expanduser()
    rf = Path(ready_file).expanduser() if ready_file else None
    lf = Path(log_file).expanduser() if log_file else None

    def _log(msg: str) -> None:
        line = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n"
        if lf is not None:
            try:
                lf.parent.mkdir(parents=True, exist_ok=True)
                with lf.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                return
            except OSError:
                pass
        print(line, end="", flush=True)

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_term = signal.signal(signal.SIGTERM, _handle_sig)
    prev_int = signal.signal(signal.SIGINT, _handle_sig)

    fwd = LoopbackTCPForwarder(
        listen_port=listen_port,
        target_host="127.0.0.1",
        target_port=target_port,
        listen_v4=listen_v4,
        listen_v6=listen_v6,
        per_process_passthrough=per_process_passthrough,
        intercept_processes=intercept_processes,
        upstream_host=upstream_host,
        log_fn=_log,
    )
    try:
        actual_port = fwd.start()
        rec = {
            "pid": os.getpid(),
            "listen_port": actual_port,
            "target_port": target_port,
            "bound_addrs": fwd.bound_addrs,
            "per_process_passthrough": fwd.per_process_passthrough,
            "intercept_processes": list(fwd.intercept_processes),
            "upstream_host": fwd.upstream_host,
            "started_at": int(time.time()),
        }
        _atomic_write_text(pf, json.dumps(rec, indent=2) + "\n", mode=0o644)
        restore_user_ownership(pf, stop_at=pf.parent)
        if lf is not None:
            restore_user_ownership(lf, stop_at=lf.parent)
        if rf is not None:
            _atomic_write_text(rf, json.dumps({"ok": True, **rec}) + "\n", mode=0o644)
        while not stop_event.is_set():
            stop_event.wait(0.5)
        _log("[forwarder] shutting down cleanly")
        return 0
    except Exception as exc:
        _log(f"[forwarder] ERROR: {exc}")
        if rf is not None:
            try:
                _atomic_write_text(rf, json.dumps({"ok": False, "error": str(exc)}) + "\n", mode=0o644)
            except OSError:
                pass
        return 1
    finally:
        fwd.stop()
        cur = _read_pid_record(pf)
        if cur and int(cur.get("pid", -1)) == os.getpid():
            pf.unlink(missing_ok=True)
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)


def start_forwarder_daemon(
    *,
    listen_port: int = 443,
    target_port: int = 8443,
    pid_file: str | Path,
    log_file: str | Path | None = None,
    restart: bool = False,
    listen_v4: str = "127.0.0.1",
    listen_v6: str | None = "::1",
    per_process_passthrough: bool | None = None,
    intercept_processes: tuple[str, ...] | list[str] | str | None = None,
    upstream_host: str = "chatgpt.com",
    startup_timeout: float = 5.0,
) -> dict[str, Any]:
    """Start detached loopback TCP forwarder and wait for bind readiness (no blind sleep)."""
    pf = Path(pid_file).expanduser()
    lf = Path(log_file).expanduser() if log_file else None
    cur = forwarder_status(pid_file=pf, listen_port=listen_port, target_port=target_port)
    if cur["running"]:
        if not restart and cur["listen_port"] == listen_port and cur["target_port"] == target_port:
            return {**cur, "status": "already_running"}
        stop_res = stop_forwarder(pid_file=pf)
        if not stop_res.get("stopped"):
            return {"status": "restart_failed", "error": stop_res.get("error", "failed stopping previous forwarder"), "stop": stop_res}
    elif cur.get("stale_pid"):
        pf.unlink(missing_ok=True)

    pf.parent.mkdir(parents=True, exist_ok=True)
    restore_user_ownership(pf.parent)
    fd, ready_name = tempfile.mkstemp(prefix=".forwarder.ready.", dir=str(pf.parent))
    os.close(fd)
    ready_p = Path(ready_name)
    ready_p.unlink(missing_ok=True)

    cmd = [
        sys.executable, "-m", "skydiving", "forwarder", "run",
        "--listen-port", str(listen_port),
        "--target-port", str(target_port),
        "--pid-file", str(pf),
        "--ready-file", str(ready_p),
        "--listen-v4", listen_v4,
    ]
    if listen_v6:
        cmd += ["--listen-v6", listen_v6]
    else:
        cmd += ["--no-ipv6"]
    if per_process_passthrough is True:
        cmd += ["--per-process-passthrough"]
    elif per_process_passthrough is False:
        cmd += ["--no-per-process-passthrough"]
    if intercept_processes:
        procs_str = ",".join(parse_intercept_processes(intercept_processes))
        cmd += ["--intercept-process", procs_str]
    if upstream_host:
        cmd += ["--upstream-host", upstream_host]
    if lf is not None:
        lf.parent.mkdir(parents=True, exist_ok=True)
        restore_user_ownership(lf.parent)
        cmd += ["--log-file", str(lf)]

    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parents[1])
    prev_pp = env.get("PYTHONPATH", "")
    if src_dir not in prev_pp.split(os.pathsep):
        env["PYTHONPATH"] = src_dir if not prev_pp else f"{src_dir}{os.pathsep}{prev_pp}"
    env["PYTHONUNBUFFERED"] = "1"

    log_fh = lf.open("a", encoding="utf-8") if lf is not None else subprocess.DEVNULL
    if lf is not None:
        restore_user_ownership(lf, stop_at=lf.parent)
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh if lf is not None else subprocess.DEVNULL,
        "stderr": log_fh if lf is not None else subprocess.DEVNULL,
        "env": env,
        "close_fds": True,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    finally:
        if lf is not None and not isinstance(log_fh, int):
            log_fh.close()

    deadline = time.monotonic() + startup_timeout
    try:
        while time.monotonic() < deadline:
            if ready_p.is_file():
                try:
                    info = json.loads(ready_p.read_text(encoding="utf-8"))
                except Exception:
                    info = None
                if isinstance(info, dict):
                    if info.get("ok"):
                        actual_port = int(info.get("listen_port", listen_port))
                        if listen_v4 and not probe_tcp_port(listen_v4, actual_port, timeout=1.0):
                            return {
                                "status": "probe_failed",
                                "error": f"Forwarder reported ready on {listen_v4}:{actual_port} but TCP probe failed.",
                                **info,
                            }
                        return {"status": "started", "running": True, "pid_file": str(pf), **info}
                    return {"status": "start_failed", "running": False, "error": str(info.get("error", "forwarder failed to start"))}
            rc = proc.poll()
            if rc is not None:
                return {
                    "status": "start_failed",
                    "running": False,
                    "error": f"Forwarder exited prematurely with code {rc}. Check {lf or 'stderr'}.",
                }
            time.sleep(0.05)
        try:
            proc.terminate()
        except OSError:
            pass
        return {
            "status": "start_timeout",
            "running": False,
            "error": f"Forwarder did not report readiness within {startup_timeout:.1f}s.",
        }
    finally:
        ready_p.unlink(missing_ok=True)
