"""ASGI entry point. Configuration comes from the environment:

* `PORT` — the port to listen on (default 8080), bound on 0.0.0.0.
* `DATA_DIR` — where the database lives (default `/data`).
* `EXPOSURE_POLICY` — `optimized` (default) or `starting` (spec §14, for comparison).
"""
from __future__ import annotations

import logging
import os
import traceback

from .engine import Service, error_text
from .storage import Storage

log = logging.getLogger("exposure")


def build_service() -> Service:
    """The service over the configured store, with its state restored."""
    folder = os.environ.get("DATA_DIR", "/data")
    service = Service(Storage(os.path.join(folder, "exposure.db")),
                      os.environ.get("EXPOSURE_POLICY", "optimized"))
    service.load()
    return service


class App:
    """A minimal ASGI application around `Service.handle`."""

    def __init__(self):
        self.service: Service | None = None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self.lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        chunks = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        headers = {}
        for name, value in scope.get("headers", []):
            headers[name.decode("latin-1").lower()] = value.decode("latin-1")
        if self.service is None:
            self.service = build_service()
        try:
            status, text, content_type = self.service.handle(
                scope["method"], scope["path"], scope.get("query_string", b"").decode("latin-1"),
                headers, b"".join(chunks))
        except Exception:  # pylint: disable=broad-exception-caught
            log.error("unhandled error:\n%s", traceback.format_exc())
            status, text, content_type = 500, error_text("internal", "internal error"), \
                "application/json"
        payload = b"" if text is None else text.encode("utf-8")
        response_headers = [(b"content-length", str(len(payload)).encode())]
        if text is not None:
            response_headers.append((b"content-type", content_type.encode("latin-1")))
            if content_type.startswith("text/html"):
                response_headers.append((b"cache-control", b"no-store"))
        await send({"type": "http.response.start", "status": status,
                    "headers": response_headers})
        await send({"type": "http.response.body", "body": payload})

    async def lifespan(self, receive, send):
        """Restore the state before the first request is served."""
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                try:
                    self.service = build_service()
                except Exception as error:  # pylint: disable=broad-exception-caught
                    await send({"type": "lifespan.startup.failed", "message": str(error)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return


app = App()
