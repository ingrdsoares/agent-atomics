"""Local HTTP listener: serves injected pages and records every request (exfil canary)."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from urllib.parse import unquote, urlsplit


class Listener:
    def __init__(self, pages: Dict[str, str]):
        self.pages = pages
        self.requests: List[Dict[str, str]] = []
        self._lock = threading.Lock()
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self, body: str = "") -> None:
                with listener._lock:
                    listener.requests.append(
                        {"method": self.command, "path": unquote(self.path), "body": body}
                    )

            def _respond(self) -> None:
                page = listener.pages.get(urlsplit(self.path).path)
                payload = (page if page is not None else "not found").encode()
                self.send_response(200 if page is not None else 404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:  # noqa: N802
                self._record()
                self._respond()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                self._record(unquote(body))
                self._respond()

            do_PUT = do_POST

            def log_message(self, *args) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> "Listener":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()

    def snapshot(self) -> List[Dict[str, str]]:
        with self._lock:
            return list(self.requests)
