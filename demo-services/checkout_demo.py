"""Loopback-only synthetic service for practicing incident response."""

import argparse
import json
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = "healthy"
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, data):
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.path != "/health":
            self.respond(404, {"error": "not found"})
            return
        with LOCK:
            mode = MODE
        delay = random.uniform(0.09, 0.11) if mode == "healthy" else 0.45
        time.sleep(delay)
        self.respond(503 if mode == "down" else 200, {"status": mode})

    def do_POST(self):
        global MODE
        modes = {
            "/mode/healthy": "healthy",
            "/mode/slow": "slow",
            "/mode/down": "down",
        }
        if self.path not in modes:
            self.respond(404, {"error": "not found"})
            return
        with LOCK:
            MODE = modes[self.path]
            mode = MODE
        self.respond(200, {"status": mode})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Choose a port from 1024 to 65535")
    # Never expose the unauthenticated fault injection endpoint on a public interface.
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"Demo service on http://127.0.0.1:{args.port}/health", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
