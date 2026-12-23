#!/usr/bin/env python3
import argparse
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_lock = threading.Lock()
_stats = {"requests": 0, "request_bytes": 0, "paths": []}
_stats_file = None
_body = b"OK"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    def _handle(self):
        global _stats
        length = int(self.headers.get("Content-Length") or 0)
        payload = self.rfile.read(length) if length > 0 else b""
        with _lock:
            _stats["requests"] += 1
            _stats["request_bytes"] += len(payload)
            _stats["paths"].append(self.path)
            write_stats()
        response = _body if isinstance(_body, bytes) else str(_body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(response)
        self.wfile.flush()

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


def write_stats():
    if not _stats_file:
        return
    tmp = _stats_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(_stats, fh)
    os.replace(tmp, _stats_file)


class V4Server(ThreadingHTTPServer):
    request_queue_size = 512
    daemon_threads = True
    allow_reuse_address = True


class V6Server(V4Server):
    address_family = socket.AF_INET6


def main():
    global _body, _stats_file
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True)
    parser.add_argument("--body", default="OK")
    parser.add_argument("--stats-file", required=True)
    parser.add_argument("--ready-file", required=True)
    args = parser.parse_args()
    host, port_text = args.listen.rsplit(":", 1)
    host = host.strip("[]")
    port = int(port_text)
    _body = args.body.encode()
    _stats_file = args.stats_file
    write_stats()
    server_cls = V6Server if ":" in host else V4Server
    server = server_cls((host, port), Handler)
    with open(args.ready_file, "w", encoding="utf-8") as fh:
        json.dump({"addr": args.listen}, fh)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
