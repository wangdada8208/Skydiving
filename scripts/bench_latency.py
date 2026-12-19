#!/usr/bin/env python3
"""Reproducible loopback latency & throughput benchmark for Skydiving.

Measures:
1. Local HTTP bridge overhead (/healthz & POST /skydiving/v1/route-task)
   - cold (new TCP connection per request)
   - warm (HTTP/1.1 keep-alive connection reuse)
   - concurrent throughput (RPS across worker threads)
2. Upstream provider adapter latency against a fast local mock HTTP server
   (execute_prepared_request cold/warm + concurrent RPS)
3. Redaction + trace logging critical-path cost (events/sec & p50/p95/p99)

All benchmarks are pure Python 3.11+ stdlib and run strictly on 127.0.0.1.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import statistics
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from skydiving.config import ProviderConfig, SkydivingConfig
from skydiving.providers import build_provider_request, execute_prepared_request
from skydiving.redaction import redact_object
from skydiving.server import create_server
from skydiving.trace import TrajectoryRecorder


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def _summarize(name: str, samples_ms: list[float], wall_s: float) -> dict[str, float]:
    p50 = _percentile(samples_ms, 50)
    p95 = _percentile(samples_ms, 95)
    p99 = _percentile(samples_ms, 99)
    mean = statistics.fmean(samples_ms) if samples_ms else 0.0
    rps = len(samples_ms) / wall_s if wall_s > 0 else 0.0
    return {
        "name": name,
        "count": len(samples_ms),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "mean_ms": round(mean, 4),
        "rps": round(rps, 1),
    }


def _start_mock_upstream() -> tuple[ThreadingHTTPServer, int]:
    body = json.dumps({"id": "mock-1", "choices": [{"message": {"content": "ok"}}]}).encode("utf-8")

    class MockHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class FastMockServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 128

        def get_request(self):
            import socket
            conn, addr = super().get_request()
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return conn, addr

    srv = FastMockServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _bench_seq(name: str, fn: Callable[[], None], n: int, warmup: int) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples: list[float] = []
    t_start = time.perf_counter()
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    wall = time.perf_counter() - t_start
    return _summarize(name, samples, wall)


def _bench_concurrent(name: str, fn: Callable[[], None], n: int, workers: int) -> dict[str, float]:
    samples: list[float] = []
    lock = threading.Lock()

    def task(_: int) -> None:
        t0 = time.perf_counter()
        fn()
        dt = (time.perf_counter() - t0) * 1000.0
        with lock:
            samples.append(dt)

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(task, range(n)))
    wall = time.perf_counter() - t_start
    return _summarize(name, samples, wall)


def run_benchmark(n: int = 200, warmup: int = 20, workers: int = 8) -> dict[str, object]:
    results: list[dict[str, float]] = []

    with tempfile.TemporaryDirectory() as tmp:
        cfg = SkydivingConfig()
        cfg.server.host = "127.0.0.1"
        cfg.server.port = 0
        cfg.trace.dir = str(Path(tmp) / "traces")
        cfg.routing.state_dir = str(Path(tmp) / "state")
        cfg.routing.hosts_file = str(Path(tmp) / "hosts")

        srv = create_server(cfg)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        mock_srv, mock_port = _start_mock_upstream()
        try:
            payload = json.dumps({"task_kind": "code_edit"}).encode("utf-8")

            # 1a. Cold /healthz (new connection per request)
            def cold_health() -> None:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                resp.read()
                conn.close()

            results.append(_bench_seq("server_healthz_cold", cold_health, n, warmup))

            # 1b. Warm keep-alive POST /skydiving/v1/route-task
            warm_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

            def warm_route() -> None:
                nonlocal warm_conn
                try:
                    warm_conn.request(
                        "POST",
                        "/skydiving/v1/route-task",
                        body=payload,
                        headers={"Content-Type": "application/json", "Connection": "keep-alive"},
                    )
                    resp = warm_conn.getresponse()
                    resp.read()
                except Exception:
                    warm_conn.close()
                    warm_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    warm_conn.request(
                        "POST",
                        "/skydiving/v1/route-task",
                        body=payload,
                        headers={"Content-Type": "application/json", "Connection": "keep-alive"},
                    )
                    resp = warm_conn.getresponse()
                    resp.read()

            results.append(_bench_seq("server_route_warm", warm_route, n, warmup))
            warm_conn.close()

            # 1c. Concurrent POST /skydiving/v1/route-task (per-thread keep-alive)
            tls = threading.local()

            def conc_route() -> None:
                conn = getattr(tls, "conn", None)
                if conn is None:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    tls.conn = conn
                try:
                    conn.request(
                        "POST",
                        "/skydiving/v1/route-task",
                        body=payload,
                        headers={"Content-Type": "application/json", "Connection": "keep-alive"},
                    )
                    resp = conn.getresponse()
                    resp.read()
                except Exception:
                    conn.close()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    tls.conn = conn
                    conn.request(
                        "POST",
                        "/skydiving/v1/route-task",
                        body=payload,
                        headers={"Content-Type": "application/json", "Connection": "keep-alive"},
                    )
                    resp = conn.getresponse()
                    resp.read()

            results.append(_bench_concurrent("server_route_concurrent", conc_route, n, workers))

            # 2. Provider adapter against local mock upstream
            prov = ProviderConfig(
                name="mock",
                kind="openai_compatible",
                base_url=f"http://127.0.0.1:{mock_port}/v1",
                api_key_env="",
                default_model="mock-model",
            )
            slot = cfg.dual_model.primary
            req = build_provider_request(prov, slot, "hello world")

            results.append(_bench_seq("provider_exec_seq", lambda: execute_prepared_request(req), n, warmup))
            results.append(_bench_concurrent("provider_exec_concurrent", lambda: execute_prepared_request(req), n, workers))

            # 3. Redaction + trace logging critical-path cost
            clean_event = {"event": "tool_call", "task": "code_edit", "status": "ok", "latency_ms": 1.2}
            results.append(_bench_seq("redaction_clean_event", lambda: redact_object(clean_event), n * 5, warmup))

            rec = TrajectoryRecorder(Path(tmp) / "bench_traces", max_sessions=5, redact=True)
            results.append(_bench_seq("trace_record_event", lambda: rec.record_event("bench", clean_event), n, warmup))
            if hasattr(rec, "flush"):
                rec.flush()
            if hasattr(rec, "close"):
                rec.close()
        finally:
            srv.shutdown()
            srv.server_close()
            mock_srv.shutdown()
            mock_srv.server_close()

    return {
        "python": sys.version.split()[0],
        "requests": n,
        "warmup": warmup,
        "workers": workers,
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Skydiving loopback latency benchmark")
    parser.add_argument("-n", "--requests", type=int, default=200)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    report = run_benchmark(n=args.requests, warmup=args.warmup, workers=args.workers)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
