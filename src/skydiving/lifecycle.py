"""One-command lifecycle orchestration (`skydiving up` / `skydiving down`)."""

from __future__ import annotations

import getpass
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Callable

from .certs import ensure_local_ca as _ensure_local_ca_impl
from .config import SkydivingConfig, default_providers, is_placeholder_secret, slot_api_key_env
from .forwarder import (
    _pid_alive,
    _pid_command_line,
    default_forwarder_pid_file,
    probe_tcp_port,
    start_forwarder_daemon,
    stop_forwarder,
)
from .platform_ops import (
    build_ca_trust_commands,
    default_ca_cert_path,
    default_hosts_file,
    normalize_platform,
    restore_user_ownership,
)
from .routes import TransactionalRouteManager
from .server import LowLatencyHTTPServer, create_server
from .skydive_bridge import SkydiveWebRTCBridge
from .split_proxy import Socks5ProxyServer, SplitTLSServer

_BEST_EFFORT_DNS_BINS = frozenset({"resolvectl", "dscacheutil"})


_AUTO_DETECT_PROVIDER_ORDER: tuple[str, ...] = (
    "openai",
    "anthropic",
    "gemini",
    "deepseek",
    "qwen",
    "kimi",
)


def _probe_local_ollama(timeout: float = 0.25) -> str | None:
    """Probe http://127.0.0.1:11434/api/tags within a short timeout; return first model name or None."""
    bounded = max(0.05, min(float(timeout), 0.29))
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=bounded)
        conn.request("GET", "/api/tags")
        resp = conn.getresponse()
        body = resp.read(65536)
        if resp.status != 200:
            return None
        payload = json.loads(body.decode("utf-8", errors="replace"))
        models = payload.get("models") if isinstance(payload, dict) else None
        if isinstance(models, list):
            for item in models:
                if isinstance(item, dict):
                    name = str(item.get("name") or item.get("model") or "").strip()
                    if name:
                        return name
        return default_providers()["ollama"].default_model
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def detect_available_provider(
    env: Mapping[str, str] | None = None,
    *,
    probe_ollama: bool = True,
    ollama_timeout: float = 0.25,
) -> tuple[str, str] | None:
    """Detect the first ready built-in provider from exported API keys or local Ollama."""
    source_env = os.environ if env is None else env
    provs = default_providers()
    for name in _AUTO_DETECT_PROVIDER_ORDER:
        p = provs.get(name)
        if p is None or not p.api_key_env:
            continue
        raw = source_env.get(p.api_key_env, "").strip()
        if raw and not is_placeholder_secret(raw):
            return (name, p.default_model)
    if probe_ollama:
        ollama_model = _probe_local_ollama(timeout=ollama_timeout)
        if ollama_model:
            return ("ollama", ollama_model)
    return None


def _bootstrap_config_from_example(
    example: Path,
    dest: Path,
    *,
    env: Mapping[str, str] | None = None,
    probe_ollama: bool = True,
) -> None:
    """Copy example TOML to dest, auto-selecting a detected provider/model if available (never writes API keys)."""
    text = example.read_text(encoding="utf-8")
    detected = detect_available_provider(env=env, probe_ollama=probe_ollama)
    if detected is not None:
        prov_name, model_name = detected
        sec_re = re.compile(r"(\[dual_model\.primary\][^\[]*)", re.DOTALL)

        def _patch_primary(match: re.Match[str]) -> str:
            block = match.group(1)
            block = re.sub(r'(?m)^provider\s*=\s*"[^"]*"', f'provider = "{prov_name}"', block, count=1)
            if model_name:
                escaped_model = model_name.replace("\\", "\\\\").replace('"', '\\"')
                block = re.sub(r'(?m)^model\s*=\s*"[^"]*"', f'model = "{escaped_model}"', block, count=1)
            return block

        text = sec_re.sub(_patch_primary, text, count=1)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")


def ensure_config_file(
    config_path: str | None,
    *,
    env: Mapping[str, str] | None = None,
    probe_ollama: bool = True,
) -> str | None:
    """Create config/skydiving.toml from skydiving.example.toml if missing, auto-detecting ready providers."""
    if config_path:
        p = Path(config_path).expanduser()
        if p.is_file():
            return str(p)
        example = p.with_name("skydiving.example.toml")
        if p.name == "skydiving.toml" and example.is_file():
            _bootstrap_config_from_example(example, p, env=env, probe_ollama=probe_ollama)
            return str(p)
        return str(p)
    default_cfg = Path("config/skydiving.toml")
    example_cfg = Path("config/skydiving.example.toml")
    if not default_cfg.is_file() and example_cfg.is_file():
        _bootstrap_config_from_example(example_cfg, default_cfg, env=env, probe_ollama=probe_ollama)
        return str(default_cfg)
    return str(default_cfg) if default_cfg.is_file() else (str(example_cfg) if example_cfg.is_file() else None)


def _effective_paths(config: SkydivingConfig, plat: str) -> tuple[str, str]:
    hosts = default_hosts_file("win32") if plat == "win32" and config.routing.hosts_file == "/etc/hosts" else config.routing.hosts_file
    ca = default_ca_cert_path("win32") if plat == "win32" and config.routing.ca_cert_path.startswith("~") else config.routing.ca_cert_path
    return hosts, ca


def _make_manager(config: SkydivingConfig, plat: str) -> TransactionalRouteManager:
    hosts, ca = _effective_paths(config, plat)
    return TransactionalRouteManager(
        state_dir=config.routing.state_dir,
        hosts_file=hosts,
        pf_anchor=config.routing.pf_anchor,
        pf_anchor_file=config.routing.pf_anchor_file,
        target_hosts=config.server.target_hosts,
        split_tls_port=config.server.split_tls_port,
        socks5_port=config.server.socks5_port,
        ca_cert_path=ca,
        target_platform=plat,
    )


def ensure_local_ca(ca_cert_path: Path, *, apply: bool) -> dict[str, Any]:
    """Ensure local Root CA cert exists; delegates to certs.ensure_local_ca."""
    return _ensure_local_ca_impl(ca_cert_path, apply=apply)


class ServerStack:
    """Shared lifecycle wrapper for Control Panel + Split-TLS + SOCKS5 servers."""

    def __init__(
        self,
        config: SkydivingConfig,
        *,
        config_path: str | Path | None = None,
        shutdown_token: str | None = None,
        allow_degraded: bool = False,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.config = config
        self.config_path = config_path
        self.shutdown_token = shutdown_token
        self.allow_degraded = allow_degraded
        self.log_fn = log_fn or (lambda msg: print(msg, flush=True))
        self.control_server: LowLatencyHTTPServer | None = None
        self.skydive_bridge: SkydiveWebRTCBridge | None = None
        self.split_server: SplitTLSServer | None = None
        self.socks_server: Socks5ProxyServer | None = None
        self.control_port: int = config.server.port
        self.split_tls_port: int | None = None
        self.socks5_port: int | None = None
        self.degraded_error: str | None = None

    def _wait_tcp_ready(self, host: str, port: int, *, timeout: float = 2.0) -> bool:
        probe_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if probe_tcp_port(probe_host, port, timeout=0.5):
                return True
            time.sleep(0.05)
        return probe_tcp_port(probe_host, port, timeout=0.5)

    def start(self) -> dict[str, Any]:
        cfg = self.config
        self.control_server = create_server(
            cfg,
            config_path=self.config_path,
            shutdown_token=self.shutdown_token,
        )
        self.control_port = int(self.control_server.server_address[1])
        try:
            self.skydive_bridge = SkydiveWebRTCBridge(
                config_path=self.config_path,
                log_fn=self.log_fn,
            )
            b_caps = self.skydive_bridge.capabilities()
            if b_caps.get("available"):
                self.log_fn(
                    f"[Skydive-Bridge] ready mode={b_caps['mode']} "
                    f"aiortc={b_caps.get('aiortc_version') or '?'} "
                    f"ws={'yes' if b_caps.get('websockets_available') else 'no'}"
                )
            elif cfg.realtime.voice_mode != "off" and cfg.realtime.upstream_url.strip():
                self.log_fn(
                    "[Skydive-Bridge] unavailable (run `skydiving bridge-setup` to enable built-in "
                    "skydive-events <-> oai-events WebRTC bridge)"
                )
            self.split_server = SplitTLSServer(
                cfg,
                host=cfg.server.host,
                port=cfg.server.split_tls_port,
                bridge=self.skydive_bridge,
                reload_fn=getattr(self.control_server, "reload_config", None),
                env_loader=getattr(self.control_server, "effective_env", None),
                log_fn=self.log_fn,
            )
            self.split_tls_port = self.split_server.start()
            self.socks_server = Socks5ProxyServer(
                host=cfg.server.host,
                port=cfg.server.socks5_port,
                split_tls_host=cfg.server.host,
                split_tls_port=self.split_tls_port,
                target_hosts=cfg.server.target_hosts,
                log_fn=self.log_fn,
            )
            self.socks5_port = self.socks_server.start()
            if not self.allow_degraded:
                if not self._wait_tcp_ready(cfg.server.host, self.split_tls_port):
                    raise RuntimeError(f"Split-TLS listener {cfg.server.host}:{self.split_tls_port} failed TCP readiness probe")
                if not self._wait_tcp_ready(cfg.server.host, self.socks5_port):
                    raise RuntimeError(f"SOCKS5 listener {cfg.server.host}:{self.socks5_port} failed TCP readiness probe")
        except Exception as exc:
            if self.socks_server is not None:
                self.socks_server.stop()
                self.socks_server = None
            if self.split_server is not None:
                self.split_server.stop()
                self.split_server = None
            self.split_tls_port = None
            self.socks5_port = None
            if not self.allow_degraded:
                self.stop()
                raise
            self.degraded_error = str(exc)
            self.log_fn(
                f"Skydiving listening on http://{cfg.server.host}:{self.control_port} "
                f"(Split-TLS/SOCKS5 unavailable: {exc})\n{traceback.format_exc(limit=3)}"
            )
            return {
                "control_port": self.control_port,
                "split_tls_port": None,
                "socks5_port": None,
                "degraded": True,
                "error": self.degraded_error,
            }

        self.log_fn(
            f"Skydiving listening on http://{cfg.server.host}:{self.control_port} "
            f"| Split-TLS https://{cfg.server.host}:{self.split_tls_port} "
            f"| SOCKS5 socks5://{cfg.server.host}:{self.socks5_port}"
        )
        return {
            "control_port": self.control_port,
            "split_tls_port": self.split_tls_port,
            "socks5_port": self.socks5_port,
            "degraded": False,
        }

    def serve_forever(self) -> None:
        if self.control_server is None:
            raise RuntimeError("ServerStack has not been started")
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        if hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
            except (ValueError, OSError):
                pass
        try:
            self.control_server.serve_forever()
        finally:
            if hasattr(signal, "SIGTERM"):
                try:
                    signal.signal(signal.SIGTERM, prev_sigterm)
                except (ValueError, OSError):
                    pass

    def stop(self) -> None:
        if self.socks_server is not None:
            try:
                self.socks_server.stop()
            except Exception:
                pass
            self.socks_server = None
        if self.split_server is not None:
            try:
                self.split_server.stop()
            except Exception:
                pass
            self.split_server = None
        if self.skydive_bridge is not None:
            try:
                self.skydive_bridge.stop()
            except Exception:
                pass
            self.skydive_bridge = None
        if self.control_server is not None:
            try:
                self.control_server.server_close()
            except Exception:
                pass
            self.control_server = None


def _pid_file(state_dir: str | Path) -> Path:
    return Path(state_dir).expanduser() / "skydiving.pid"


def _fallback_state_dir(primary_state_dir: str | Path) -> Path:
    """Return a deterministic, per-user, user-writable runtime state directory under tempdir."""
    if os.name == "posix" and hasattr(os, "getuid"):
        user_tag = f"uid-{os.getuid()}"
    else:
        try:
            raw_user = getpass.getuser() or "user"
        except Exception:
            raw_user = "user"
        user_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_user).strip("_") or "user"
    resolved_primary = str(Path(primary_state_dir).expanduser().resolve(strict=False))
    dir_hash = hashlib.sha256(resolved_primary.encode("utf-8")).hexdigest()[:12]
    return Path(tempfile.gettempdir()) / f"skydiving-state-{user_tag}" / dir_hash


def _fallback_pid_file(state_dir: str | Path) -> Path:
    return _fallback_state_dir(state_dir) / "skydiving.pid"


def _candidate_pid_files(state_dir: str | Path) -> list[Path]:
    primary = _pid_file(state_dir)
    fallback = _fallback_pid_file(state_dir)
    if str(primary) == str(fallback):
        return [primary]
    return [primary, fallback]


def _remove_pid_file(pf: Path) -> None:
    try:
        pf.unlink(missing_ok=True)
    except OSError:
        pass


def _write_pid_record_atomic(pf: Path, record: dict[str, Any], *, dir_mode: int | None = None) -> None:
    pf.parent.mkdir(parents=True, exist_ok=True)
    if dir_mode is not None and os.name == "posix":
        try:
            os.chmod(pf.parent, dir_mode)
        except OSError:
            pass
    fd, tmp_name = tempfile.mkstemp(prefix=f".{pf.name}.skydiving.", dir=str(pf.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(record, indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, pf)
    except Exception:
        _remove_pid_file(tmp)
        raise
    restore_user_ownership(pf, stop_at=pf.parent)


def _write_pid_record(
    pf: Path,
    *,
    pid: int,
    control_host: str,
    control_port: int,
    shutdown_token: str | None = None,
    fallback_on_permission_error: bool = True,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "pid": int(pid),
        "marker": "skydiving-lifecycle",
        "control_host": control_host,
        "control_port": int(control_port),
        "started_at": int(time.time()),
    }
    if shutdown_token:
        record["shutdown_token"] = shutdown_token
    try:
        _write_pid_record_atomic(pf, record)
        return {**record, "pid_file": str(pf), "fallback_used": False}
    except PermissionError as exc:
        if not fallback_on_permission_error:
            raise
        fallback_pf = _fallback_pid_file(pf.parent)
        if os.name == "posix":
            try:
                fallback_pf.parent.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(fallback_pf.parent.parent, 0o700)
            except OSError:
                pass
        _write_pid_record_atomic(fallback_pf, record, dir_mode=0o700)
        print(
            f"WARNING: Primary state directory '{pf.parent}' is not writable ({exc}); "
            f"using fallback PID file '{fallback_pf}'. "
            f"If '{pf.parent}' is owned by root, repair its ownership or run 'Stop & Rollback'.",
            file=sys.stderr,
            flush=True,
        )
        return {**record, "pid_file": str(fallback_pf), "fallback_used": True}


def _read_pid_record(pf: Path) -> dict[str, Any] | None:
    if not pf.is_file():
        return None
    try:
        raw = pf.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        if raw.startswith("{"):
            data = json.loads(raw)
            return data if isinstance(data, dict) and isinstance(data.get("pid"), int) else None
        return {"pid": int(raw)}
    except Exception:
        return None


def read_lifecycle_pid_record(state_dir: str | Path) -> tuple[Path | None, dict[str, Any] | None]:
    """Locate the active lifecycle PID record across primary and fallback state directories."""
    candidates = _candidate_pid_files(state_dir)
    first_valid: tuple[Path, dict[str, Any]] | None = None
    first_existing: Path | None = None
    for cand in candidates:
        try:
            exists = cand.is_file()
        except OSError:
            exists = False
        if not exists:
            continue
        if first_existing is None:
            first_existing = cand
        rec = _read_pid_record(cand)
        if rec is None:
            continue
        if first_valid is None:
            first_valid = (cand, rec)
        if _pid_alive(int(rec["pid"])):
            return cand, rec
    if first_valid is not None:
        return first_valid
    return first_existing, None


def is_skydiving_lifecycle_pid(pid: int) -> bool:
    """Verify pid is alive and belongs to a Skydiving server/lifecycle process (not an unrelated recycled PID)."""
    if not _pid_alive(pid):
        return False
    cmdline = _pid_command_line(pid).lower()
    if not cmdline:
        return False
    return "skydiving" in cmdline and "forwarder" not in cmdline


def _request_graceful_shutdown(host: str, port: int, token: str, *, timeout: float = 2.0) -> bool:
    target_host = host if host in ("127.0.0.1", "localhost", "::1") else "127.0.0.1"
    conn = http.client.HTTPConnection(target_host, int(port), timeout=timeout)
    try:
        conn.request(
            "POST",
            "/skydiving/internal/shutdown",
            body=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-Skydiving-Shutdown-Token": token,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        resp.read()
        return resp.status == 200
    except OSError:
        return False
    finally:
        conn.close()


def _stop_tracked_pid(
    state_dir: str | Path,
    *,
    apply: bool,
    platform_name: str | None = None,
    wait_seconds: float = 3.0,
) -> dict[str, Any]:
    pf, rec = read_lifecycle_pid_record(state_dir)
    if pf is None:
        return {"status": "no_pid_file", "stopped": False}
    if rec is None:
        if apply:
            _remove_pid_file(pf)
        return {"status": "invalid_pid_file", "stopped": False, "pid_file": str(pf)}
    pid = int(rec["pid"])
    if not apply:
        return {"status": "dry_run", "pid": pid, "stopped": False, "pid_file": str(pf)}
    if not _pid_alive(pid):
        _remove_pid_file(pf)
        return {"status": "stale_pid", "pid": pid, "stopped": False, "pid_file": str(pf)}
    if not is_skydiving_lifecycle_pid(pid):
        return {
            "status": "refused_pid_mismatch",
            "pid": pid,
            "stopped": False,
            "pid_file": str(pf),
            "error": f"PID {pid} is alive but does not look like a Skydiving process; refusing to signal.",
        }

    plat = normalize_platform(platform_name)
    token = str(rec.get("shutdown_token") or "")
    control_port = rec.get("control_port")
    control_host = str(rec.get("control_host") or "127.0.0.1")

    if token and isinstance(control_port, int) and control_port > 0:
        if _request_graceful_shutdown(control_host, control_port, token):
            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline:
                if not _pid_alive(pid):
                    _remove_pid_file(pf)
                    return {"status": "stopped", "pid": pid, "stopped": True, "method": "graceful_shutdown", "pid_file": str(pf)}
                time.sleep(0.05)

    stopped = False
    method = "sigterm"
    if plat == "win32" or os.name == "nt":
        method = "taskkill"
        try:
            res = subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            stopped = res.returncode == 0 or not _pid_alive(pid)
        except Exception as exc:
            return {"status": "signal_error", "pid": pid, "stopped": False, "pid_file": str(pf), "error": str(exc)}
    else:
        try:
            os.kill(pid, signal.SIGTERM)
            stopped = True
        except ProcessLookupError:
            _remove_pid_file(pf)
            return {"status": "stale_pid", "pid": pid, "stopped": False, "pid_file": str(pf)}
        except OSError as exc:
            return {"status": "signal_error", "pid": pid, "stopped": False, "pid_file": str(pf), "error": str(exc)}

        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                break
            time.sleep(0.05)

    _remove_pid_file(pf)
    return {"status": "stopped" if stopped else "stale_pid", "pid": pid, "stopped": stopped, "method": method, "pid_file": str(pf)}


def _run_route_commands(
    commands: list[list[str]],
    *,
    stop_on_error: bool = True,
) -> tuple[bool, list[dict[str, Any]]]:
    results: list[dict[str, Any]] = []
    all_ok = True
    for cmd in commands:
        if not cmd:
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0)
            ok = res.returncode == 0
            entry: dict[str, Any] = {
                "command": cmd,
                "returncode": res.returncode,
                "ok": ok,
                "status": "ok" if ok else "failed",
            }
            err = (res.stderr or res.stdout or "").strip()
            if err and not ok:
                entry["error"] = err[:400]
            results.append(entry)
            if not ok:
                all_ok = False
                if stop_on_error:
                    break
        except FileNotFoundError as exc:
            if cmd[0] in _BEST_EFFORT_DNS_BINS:
                results.append({"command": cmd, "ok": True, "status": "skipped_missing_binary", "detail": str(exc)})
            else:
                results.append({"command": cmd, "ok": False, "status": "missing_binary", "error": str(exc)})
                all_ok = False
                if stop_on_error:
                    break
        except Exception as exc:
            results.append({"command": cmd, "ok": False, "status": "error", "error": str(exc)})
            all_ok = False
            if stop_on_error:
                break
    return all_ok, results


def run_up(
    config: SkydivingConfig,
    *,
    apply: bool = False,
    platform_name: str | None = None,
    ca_scope: str = "user",
    start_server: bool = True,
    serve_fn: Callable[[SkydivingConfig], None] | None = None,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """One-command start: recover -> CA check/plan -> start proxy stack & forwarder -> apply routes -> serve."""
    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    mgr = _make_manager(config, plat)

    recovery = mgr.recover()
    ca_path_obj = Path(ca_str).expanduser()
    ca_cert = ensure_local_ca(ca_path_obj, apply=apply)
    if apply:
        restore_user_ownership(ca_path_obj.parent, recursive=True)
    ca_trust = build_ca_trust_commands(ca_str, platform_name=plat, scope=ca_scope)

    primary = config.dual_model.primary
    api_key_ready = config.providers[primary.provider].has_api_key(override_env=primary.api_key_env_override)
    warnings: list[str] = []
    if not api_key_ready:
        env_name = slot_api_key_env(config, primary) or config.providers[primary.provider].api_key_env
        warnings.append(f"API key env '{env_name}' is not set yet; running in local/control mode.")

    summary: dict[str, Any] = {
        "action": "up",
        "mode": "apply" if apply else "dry_run",
        "os_platform": plat,
        "api_key_configured": api_key_ready,
        "warnings": warnings,
        "recovery": recovery,
        "ca_cert": ca_cert,
        "ca_trust_plan": ca_trust,
        "served": False,
        "auto_rolled_back": False,
    }

    if not apply:
        summary["routes"] = mgr.apply(dry_run=True)
        return summary

    if not start_server:
        summary["routes"] = mgr.apply(dry_run=False)
        return summary

    pf = _pid_file(config.routing.state_dir)

    if serve_fn is not None:
        summary["routes"] = mgr.apply(dry_run=False)
        pid_rec = _write_pid_record(
            pf,
            pid=os.getpid(),
            control_host=config.server.host,
            control_port=config.server.port,
        )
        active_pf = Path(pid_rec.get("pid_file") or pf)
        try:
            summary["served"] = True
            serve_fn(config)
        except KeyboardInterrupt:
            summary["interrupted"] = True
        finally:
            summary["rollback"] = mgr.rollback(dry_run=False)
            summary["auto_rolled_back"] = True
            _remove_pid_file(active_pf)
        return summary

    shutdown_token = secrets.token_hex(16)
    stack = ServerStack(config, config_path=config_path, shutdown_token=shutdown_token, allow_degraded=False)
    fwd_pid_file = default_forwarder_pid_file(config.routing.state_dir)
    forwarder_started = False
    hosts_applied = False
    rollback_commands: list[list[str]] = []
    active_pf = pf

    try:
        # 1. Start full proxy stack (Control + Split-TLS + SOCKS5) and verify TCP readiness BEFORE touching hosts
        stack_info = stack.start()
        summary["server_stack"] = stack_info

        # 2. Start loopback port 443 forwarder on macOS and Linux BEFORE touching hosts
        if plat in ("darwin", "linux"):
            primary_target = config.server.target_hosts[0] if config.server.target_hosts else "chatgpt.com"
            fwd_res = start_forwarder_daemon(
                listen_port=443,
                target_port=int(stack_info["split_tls_port"]),
                pid_file=fwd_pid_file,
                per_process_passthrough=(config.server.per_process_passthrough if plat == "darwin" else False),
                intercept_processes=config.server.intercept_process,
                upstream_host=primary_target,
            )
            summary["forwarder"] = fwd_res
            if not fwd_res.get("running"):
                raise RuntimeError(f"Port 443 forwarder failed to start: {fwd_res.get('error', fwd_res)}")
            forwarder_started = True

        # 3. Apply hosts redirection now that proxy stack + forwarder are ready
        apply_res = mgr.apply(dry_run=False, execute_platform_commands=False)
        summary["routes"] = apply_res
        hosts_applied = True
        plan_dict = apply_res.get("plan", {}) if isinstance(apply_res, dict) else {}
        post_cmds = list(plan_dict.get("post_apply_commands", []))
        rollback_commands = list(plan_dict.get("rollback_commands", []))

        # 4. Execute platform post_apply_commands (DNS flush, Windows netsh portproxy/firewall, macOS pfctl)
        if post_cmds:
            cmds_ok, cmd_results = _run_route_commands(post_cmds, stop_on_error=True)
            summary["post_apply_command_results"] = cmd_results
            if not cmds_ok:
                failed = next((r for r in cmd_results if not r.get("ok")), {})
                raise RuntimeError(f"Route apply command failed: {failed.get('command')} ({failed.get('error', failed.get('status'))})")

        # 5. Record structured PID file for verified stop / Windows graceful shutdown
        pid_rec = _write_pid_record(
            pf,
            pid=os.getpid(),
            control_host=config.server.host,
            control_port=stack.control_port,
            shutdown_token=shutdown_token,
        )
        active_pf = Path(pid_rec.get("pid_file") or pf)
        restore_user_ownership(config.routing.state_dir, recursive=True)
    except Exception as exc:
        summary["status"] = "startup_failed"
        summary["error"] = str(exc)
        print(f"Skydiving startup failed: {exc}", file=sys.stderr, flush=True)
        if hosts_applied:
            summary["rollback"] = mgr.rollback(dry_run=False, execute_platform_commands=False)
            summary["auto_rolled_back"] = True
            if rollback_commands:
                _, rb_cmd_res = _run_route_commands(rollback_commands, stop_on_error=False)
                summary["rollback_command_results"] = rb_cmd_res
        if forwarder_started:
            summary["forwarder_stop"] = stop_forwarder(pid_file=fwd_pid_file)
        stack.stop()
        _remove_pid_file(active_pf)
        return summary

    try:
        summary["served"] = True
        stack.serve_forever()
    except KeyboardInterrupt:
        summary["interrupted"] = True
    finally:
        stack.stop()
        if forwarder_started:
            summary["forwarder_stop"] = stop_forwarder(pid_file=fwd_pid_file)
        summary["rollback"] = mgr.rollback(dry_run=False, execute_platform_commands=False)
        if rollback_commands:
            _, rb_cmd_res = _run_route_commands(rollback_commands, stop_on_error=False)
            summary["rollback_command_results"] = rb_cmd_res
        summary["auto_rolled_back"] = True
        _remove_pid_file(active_pf)
        restore_user_ownership(config.routing.state_dir, recursive=True)
    return summary


def run_down(
    config: SkydivingConfig,
    *,
    apply: bool = False,
    platform_name: str | None = None,
    ca_scope: str = "user",
) -> dict[str, Any]:
    """One-command stop & exact rollback of processes, forwarder, hosts, and OS routing rules."""
    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    mgr = _make_manager(config, plat)
    pid_res = _stop_tracked_pid(config.routing.state_dir, apply=apply, platform_name=plat)
    fwd_pid_file = default_forwarder_pid_file(config.routing.state_dir)
    if apply:
        fwd_res = stop_forwarder(pid_file=fwd_pid_file)
    else:
        fwd_res = {"status": "dry_run", "stopped": False, "pid_file": str(fwd_pid_file)}
    recovery = mgr.recover() if apply else {"status": "skipped_dry_run", "recovered": False}
    rb = mgr.rollback(dry_run=not apply, execute_platform_commands=False)
    rb_cmds = list(rb.get("rollback_commands", [])) if isinstance(rb, dict) else []
    if apply and rb_cmds:
        _, rb_cmd_results = _run_route_commands(rb_cmds, stop_on_error=False)
    else:
        rb_cmd_results = [{"command": cmd, "status": "dry_run", "ok": True} for cmd in rb_cmds]
    return {
        "action": "down",
        "mode": "apply" if apply else "dry_run",
        "os_platform": plat,
        "process": pid_res,
        "forwarder": fwd_res,
        "recovery": recovery,
        "rollback": rb,
        "rollback_command_results": rb_cmd_results,
        "ca_trust_rollback_plan": build_ca_trust_commands(ca_str, platform_name=plat, scope=ca_scope)["rollback"],
    }


def _safe_expanduser(raw_path: str | Path) -> Path:
    p = Path(raw_path)
    try:
        return p.expanduser()
    except (RuntimeError, OSError):
        return p


def _safe_path_is_file(raw_path: str | Path | None) -> bool:
    if not raw_path:
        return False
    try:
        return _safe_expanduser(raw_path).is_file()
    except (RuntimeError, OSError):
        return False


def initialize_local_workspace(
    config: SkydivingConfig,
    *,
    config_path: str | Path | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Create local unprivileged directories (state, logs/traces, certs) and ensure config file exists."""
    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    resolved_cfg = ensure_config_file(config_path)
    state_dir = _safe_expanduser(config.routing.state_dir)
    trace_dir = _safe_expanduser(config.trace.dir)
    cert_dir = _safe_expanduser(ca_str).parent
    created: list[str] = []
    for d in (state_dir, trace_dir, cert_dir):
        if not d.exists():
            created.append(str(d))
        d.mkdir(parents=True, exist_ok=True)
    return {
        "status": "initialized",
        "os_platform": plat,
        "config_path": str(resolved_cfg),
        "state_dir": str(state_dir),
        "trace_dir": str(trace_dir),
        "cert_dir": str(cert_dir),
        "created_dirs": created,
    }


def setup_ca_for_ui(
    config: SkydivingConfig,
    *,
    platform_name: str | None = None,
    scope: str = "user",
) -> dict[str, Any]:
    """Generate local Root CA + leaf cert and install/verify trust cleanly for the Control Panel."""
    from .certs import ensure_host_leaf_cert, install_ca_system_trust, verify_cert_system_trust

    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    ca_path_obj = _safe_expanduser(ca_str)
    ca_res = ensure_local_ca(ca_path_obj, apply=True)
    primary_host = config.server.target_hosts[0] if config.server.target_hosts else "chatgpt.com"
    if ca_res.get("status") not in ("exists", "generated"):
        return {"ok": False, "status": ca_res.get("status", "failed"), "ca_cert": ca_res, "error": ca_res.get("error", "CA generation failed")}

    leaf_res = ensure_host_leaf_cert(primary_host, ca_path_obj, apply=True)
    leaf_path_obj = Path(leaf_res["cert_path"]) if leaf_res.get("cert_path") else None
    verify_target = leaf_path_obj if (leaf_path_obj and leaf_path_obj.is_file()) else ca_path_obj
    pre_verify = verify_cert_system_trust(
        verify_target,
        host=primary_host if verify_target == leaf_path_obj else None,
        platform_name=plat,
    )
    if pre_verify.get("trusted") is True:
        return {
            "ok": True,
            "status": "already_trusted",
            "trusted": True,
            "ca_cert": ca_res,
            "leaf_cert": leaf_res,
            "trust_status": pre_verify,
        }

    eff_scope = "user" if plat == "darwin" else scope
    trust_install = install_ca_system_trust(
        ca_path_obj,
        scope=eff_scope,
        platform_name=plat,
        verify_leaf_path=leaf_path_obj if (leaf_path_obj and leaf_path_obj.is_file()) else None,
        verify_host=primary_host,
    )
    return {
        "ok": bool(trust_install.get("trusted") is True),
        "status": str(trust_install.get("status") or "install_failed"),
        "trusted": bool(trust_install.get("trusted") is True),
        "ca_cert": ca_res,
        "leaf_cert": leaf_res,
        "trust_install": trust_install,
        "trust_commands": build_ca_trust_commands(str(ca_path_obj), platform_name=plat, scope=eff_scope),
    }


def _is_elevated_process(platform_name: str) -> bool:
    if platform_name == "win32" or os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def _sh_quote(val: str) -> str:
    return "'" + val.replace("'", "'\\''") + "'"


def _ps_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def _run_elevated_shell_commands(
    commands: list[str],
    *,
    platform_name: str,
) -> tuple[int, str]:
    """Trigger native OS elevation (osascript on macOS, UAC on Windows) for privileged routing operations."""
    if platform_name == "darwin":
        joined = " && ".join(commands)
        escaped = joined.replace("\\", "\\\\").replace('"', '\\"')
        script = f'do shell script "{escaped}" with administrator privileges'
        res = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=120.0)
        out = "\n".join(p.strip() for p in (res.stdout, res.stderr) if p and p.strip())
        return res.returncode, out
    if platform_name == "win32":
        ps_cmd = "; ".join(commands)
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                f"$p = Start-Process -FilePath 'powershell' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command',{_ps_quote(ps_cmd)}) -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
            ],
            capture_output=True,
            text=True,
            timeout=120.0,
        )
        out = "\n".join(p.strip() for p in (res.stdout, res.stderr) if p and p.strip())
        return res.returncode, out
    return 1, "Elevation is only supported automatically on macOS and Windows; run with sudo on Linux."


def start_routing_for_ui(
    config: SkydivingConfig,
    *,
    config_path: str | Path | None = None,
    platform_name: str | None = None,
    elevate: bool = True,
) -> dict[str, Any]:
    """On-demand Start Routing from the Control Panel: prepare CA, start forwarder, apply hosts rules."""
    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    ca_path_obj = _safe_expanduser(ca_str)
    ca_res = ensure_local_ca(ca_path_obj, apply=True)
    if ca_res.get("status") not in ("exists", "generated"):
        return {"ok": False, "status": "ca_failed", "error": ca_res.get("error", "CA init failed"), "ca_cert": ca_res}

    mgr = _make_manager(config, plat)
    fwd_pid_file = default_forwarder_pid_file(config.routing.state_dir)
    primary_target = config.server.target_hosts[0] if config.server.target_hosts else "chatgpt.com"

    # Direct path when already elevated or elevation disabled (e.g. unit tests / root).
    if not elevate or _is_elevated_process(plat):
        forwarder_started = False
        hosts_applied = False
        rollback_commands: list[list[str]] = []
        result: dict[str, Any] = {"ok": False, "action": "routing_start", "os_platform": plat, "ca_cert": ca_res}
        try:
            if plat in ("darwin", "linux"):
                fwd_res = start_forwarder_daemon(
                    listen_port=443,
                    target_port=int(config.server.split_tls_port),
                    pid_file=fwd_pid_file,
                    restart=True,
                    per_process_passthrough=(config.server.per_process_passthrough if plat == "darwin" else False),
                    intercept_processes=config.server.intercept_process,
                    upstream_host=primary_target,
                )
                result["forwarder"] = fwd_res
                if not fwd_res.get("running"):
                    raise RuntimeError(f"Port 443 forwarder failed to start: {fwd_res.get('error', fwd_res)}")
                forwarder_started = True

            apply_res = mgr.apply(dry_run=False, execute_platform_commands=False)
            result["routes"] = apply_res
            hosts_applied = True
            plan_dict = apply_res.get("plan", {}) if isinstance(apply_res, dict) else {}
            post_cmds = list(plan_dict.get("post_apply_commands", []))
            rollback_commands = list(plan_dict.get("rollback_commands", []))
            if post_cmds:
                cmds_ok, cmd_results = _run_route_commands(post_cmds, stop_on_error=True)
                result["post_apply_command_results"] = cmd_results
                if not cmds_ok:
                    failed = next((r for r in cmd_results if not r.get("ok")), {})
                    raise RuntimeError(f"Route apply command failed: {failed.get('command')} ({failed.get('error', failed.get('status'))})")
            result["ok"] = True
            result["status"] = "routing_active"
            return result
        except Exception as exc:
            result["status"] = "routing_start_failed"
            result["error"] = str(exc)
            if hosts_applied:
                result["rollback"] = mgr.rollback(dry_run=False, execute_platform_commands=False)
                result["auto_rolled_back"] = True
                if rollback_commands:
                    _run_route_commands(rollback_commands, stop_on_error=False)
            if forwarder_started:
                result["forwarder_stop"] = stop_forwarder(pid_file=fwd_pid_file)
            return result

    # On-demand OS elevation path for unprivileged desktop launches
    src_root = str(Path(__file__).resolve().parents[1])
    cfg_p = _safe_expanduser(config_path) if config_path else None
    cfg_args = ["--config", str(cfg_p.resolve())] if (cfg_p is not None and _safe_path_is_file(cfg_p)) else []
    if plat == "darwin":
        uid = os.getuid()
        gid = os.getgid()
        real_user = os.environ.get("USER") or ""
        py_bin = _sh_quote(sys.executable)
        cfg_str = " ".join(_sh_quote(a) for a in cfg_args)
        cfg_part = f" {cfg_str}" if cfg_str else ""
        state_dir = str(_safe_expanduser(config.routing.state_dir).resolve())
        ca_dir = str(ca_path_obj.resolve().parent)
        repair = f"(for _d in {_sh_quote(state_dir)} {_sh_quote(ca_dir)}; do [ -e \"$_d\" ] && /usr/sbin/chown -R {uid}:{gid} \"$_d\" 2>/dev/null || true; done)"
        cmds = [
            f"export SUDO_UID={uid} SUDO_GID={gid} SKYDIVING_REAL_USER={_sh_quote(real_user)} PYTHONPATH={_sh_quote(src_root)}",
            f"{py_bin} -m skydiving{cfg_part} routes apply --apply",
            f"{py_bin} -m skydiving{cfg_part} forwarder start --listen-port 443 --target-port {int(config.server.split_tls_port)} --pid-file {_sh_quote(str(fwd_pid_file.resolve()))} --restart",
            "(dscacheutil -flushcache || true)",
            "(killall -HUP mDNSResponder || true)",
            repair,
        ]
        rc, out = _run_elevated_shell_commands(cmds, platform_name=plat)
    elif plat == "win32":
        py_bin = _ps_quote(sys.executable)
        cfg_part = " ".join(_ps_quote(a) for a in cfg_args)
        args_str = f"-m skydiving {cfg_part} routes --platform win32 apply --apply".strip()
        cmds = [
            f"$env:PYTHONPATH = {_ps_quote(src_root)}",
            f"& {py_bin} {args_str}",
        ]
        rc, out = _run_elevated_shell_commands(cmds, platform_name=plat)
    else:
        return {"ok": False, "status": "elevation_required", "error": "Root privileges are required to modify hosts and bind port 443. Run with sudo."}

    if rc == 0:
        return {"ok": True, "status": "routing_active", "os_platform": plat, "elevated": True, "ca_cert": ca_res}
    return {"ok": False, "status": "routing_start_failed", "os_platform": plat, "elevated": True, "returncode": rc, "error": out or f"Elevation cancelled or failed (exit {rc})"}


def stop_routing_for_ui(
    config: SkydivingConfig,
    *,
    config_path: str | Path | None = None,
    platform_name: str | None = None,
    elevate: bool = True,
) -> dict[str, Any]:
    """On-demand Stop Routing from the Control Panel: stop forwarder and restore hosts byte-for-byte."""
    plat = normalize_platform(platform_name)
    mgr = _make_manager(config, plat)
    fwd_pid_file = default_forwarder_pid_file(config.routing.state_dir)

    if not elevate or _is_elevated_process(plat):
        fwd_res = stop_forwarder(pid_file=fwd_pid_file)
        rb = mgr.rollback(dry_run=False, execute_platform_commands=False)
        rb_cmds = list(rb.get("rollback_commands", [])) if isinstance(rb, dict) else []
        rb_cmd_results: list[dict[str, Any]] = []
        if rb_cmds:
            _, rb_cmd_results = _run_route_commands(rb_cmds, stop_on_error=False)
        return {
            "ok": True,
            "action": "routing_stop",
            "status": "routing_stopped",
            "os_platform": plat,
            "forwarder": fwd_res,
            "rollback": rb,
            "rollback_command_results": rb_cmd_results,
        }

    src_root = str(Path(__file__).resolve().parents[1])
    cfg_p = _safe_expanduser(config_path) if config_path else None
    cfg_args = ["--config", str(cfg_p.resolve())] if (cfg_p is not None and _safe_path_is_file(cfg_p)) else []
    if plat == "darwin":
        uid = os.getuid()
        gid = os.getgid()
        real_user = os.environ.get("USER") or ""
        py_bin = _sh_quote(sys.executable)
        cfg_str = " ".join(_sh_quote(a) for a in cfg_args)
        cfg_part = f" {cfg_str}" if cfg_str else ""
        state_dir = str(_safe_expanduser(config.routing.state_dir).resolve())
        repair = f"([ -e {_sh_quote(state_dir)} ] && /usr/sbin/chown -R {uid}:{gid} {_sh_quote(state_dir)} 2>/dev/null || true)"
        cmds = [
            f"export SUDO_UID={uid} SUDO_GID={gid} SKYDIVING_REAL_USER={_sh_quote(real_user)} PYTHONPATH={_sh_quote(src_root)}",
            f"({py_bin} -m skydiving{cfg_part} forwarder stop --pid-file {_sh_quote(str(fwd_pid_file.resolve()))} >/dev/null 2>&1 || true)",
            f"{py_bin} -m skydiving{cfg_part} routes rollback --apply",
            "(dscacheutil -flushcache || true)",
            "(killall -HUP mDNSResponder || true)",
            repair,
        ]
        rc, out = _run_elevated_shell_commands(cmds, platform_name=plat)
    elif plat == "win32":
        py_bin = _ps_quote(sys.executable)
        cfg_part = " ".join(_ps_quote(a) for a in cfg_args)
        args_str = f"-m skydiving {cfg_part} routes --platform win32 rollback --apply".strip()
        cmds = [
            f"$env:PYTHONPATH = {_ps_quote(src_root)}",
            f"& {py_bin} {args_str}",
        ]
        rc, out = _run_elevated_shell_commands(cmds, platform_name=plat)
    else:
        return {"ok": False, "status": "elevation_required", "error": "Root privileges are required to restore hosts. Run with sudo."}

    if rc == 0:
        return {"ok": True, "status": "routing_stopped", "os_platform": plat, "elevated": True}
    return {"ok": False, "status": "routing_stop_failed", "os_platform": plat, "elevated": True, "returncode": rc, "error": out or f"Elevation cancelled or failed (exit {rc})"}
