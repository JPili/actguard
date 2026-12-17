#!/usr/bin/env python3
"""Optional lightweight local fault-delay worker for standalone ActGuard dev mode.

Deployment modes (no route conflict across the 3-repo suite):
1. Standalone Go distroless image (default):
   Neither `ACTGUARD_CHAOS_WORKER_PY` nor `ACTGUARD_CHAOS_WORKER_CMD` is set;
   `internal/chaos` executes all deterministic fault simulations natively in Go
   with zero Python memory footprint.
2. Standalone local development fallback (this script):
   Set `ACTGUARD_CHAOS_WORKER_PY=chaos_worker/app.py` to lazy-spawn this minimal
   stdlib/FastAPI helper on `127.0.0.1:8082` serving `GET /healthz` and
   `POST /chaos/fault`.
3. Consolidated 1-container Render deployment (`JPili/actguard-infra-chaos`):
   Mount the full `services/chaos-engine` FastAPI service (1 uvicorn worker,
   pure-HTTP OTel, zero `grpcio`) via `ACTGUARD_CHAOS_WORKER_CMD` / `CHAOS_ENGINE_CMD`.
   ActGuard PID 1 reverse-proxies `/v1/chaos/*`, `/v1/evals/*`, `/v1/spans`,
   `/v1/ledger`, `/v1/ledger/*`, `/v1/webhooks/stripe-test`, and
   `/actguard.v1.ChaosService/*` to `127.0.0.1:8082` and auto-reaps the process
   after `ACTGUARD_CHAOS_IDLE_TTL` (default `5m`).
"""

import argparse
import json
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

MAX_BODY_BYTES = 16384


def evaluate_fault(payload: Any) -> dict[str, Any]:
    data = payload if isinstance(payload, dict) else {}
    preset = str(data.get("preset", "unknown"))
    fault_mode = str(data.get("fault_mode", "midflight_lease_stall"))
    raw_delay = data.get("delay_ms", 10)
    try:
        delay_ms = int(raw_delay)
    except (TypeError, ValueError):
        delay_ms = 10
    delay_ms = min(max(delay_ms, 0), 200)
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)
    return {
        "injected": True,
        "preset": preset,
        "fault_mode": fault_mode,
        "delay_ms": delay_ms,
    }


def run_stdlib(host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "mode": "lightweight_fallback"})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
            if self.path != "/chaos/fault":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                declared_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if declared_len < 0:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if declared_len > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return
            raw = self.rfile.read(declared_len) if declared_len > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                payload = {}
            self._send_json(200, evaluate_fault(payload))

    server = HTTPServer((host, port), Handler)

    def _shutdown_handler(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="ActGuard optional lightweight chaos fault worker")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8082)
    args = parser.parse_args()

    try:
        from fastapi import FastAPI
        import uvicorn

        app = FastAPI(title="actguard-chaos-worker-fallback")

        @app.get("/healthz")
        def healthz() -> dict[str, str]:
            return {"status": "ok", "mode": "lightweight_fallback"}

        @app.post("/chaos/fault")
        def fault(payload: dict[str, Any]) -> dict[str, Any]:
            return evaluate_fault(payload)

        uvicorn.run(app, host=args.host, port=args.port, workers=1, log_level="warning")
    except ImportError:
        run_stdlib(args.host, args.port)


if __name__ == "__main__":
    main()
