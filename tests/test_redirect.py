"""The sensor token stays with the configured server."""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel_aegis import __main__ as sensor  # noqa: E402


def test_token_is_not_sent_to_a_redirect_target(monkeypatch):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            seen.append((self.path, self.headers.get("X-Aegis-Token")))
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def do_GET(self):
            seen.append((self.path, self.headers.get("X-Aegis-Token")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(sensor, "read_token", lambda sc: "secret")
    try:
        sensor.post({"url": "http://127.0.0.1:%d" % server.server_port}, {})
    finally:
        server.shutdown()
        server.server_close()
    assert seen == [("/api/aegis/ingest", "secret"), ("/elsewhere", None)]
