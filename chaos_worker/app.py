#!/usr/bin/env python3
"""Optional local chaos worker for ActGuard (127.0.0.1:8082, POST /chaos/fault)."""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def evaluate_fault(payload: dict) -> dict:
    preset = payload.get("preset", "unknown")
    delay_ms = min(max(int(payload.get("delay_ms", 10)), 0), 200)
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)
    return {
        "injected": True,
        "preset": preset,
        "fault_mode": payload.get("fault_mode", "midflight_lease_stall"),
        "delay_ms": delay_ms,
    }


def run_stdlib(host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/healthz":
                body = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):  # noqa: N802
            if self.path != "/chaos/fault":
                self.send_response(404)
                self.end_headers()
                return
            length = min(int(self.headers.get("Content-Length", "0")), 16384)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                payload = {}
            out = json.dumps(evaluate_fault(payload)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = HTTPServer((host, port), Handler)
    server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="ActGuard optional chaos fault worker")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8082)
    args = parser.parse_args()

    try:
        from fastapi import FastAPI
        import uvicorn

        app = FastAPI(title="actguard-chaos-worker")

        @app.get("/healthz")
        def healthz():
            return {"status": "ok"}

        @app.post("/chaos/fault")
        def fault(payload: dict):
            return evaluate_fault(payload)

        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    except ImportError:
        run_stdlib(args.host, args.port)


if __name__ == "__main__":
    main()
