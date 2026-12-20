"""Builder's tests drive `Service.handle` directly over a temporary store."""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.engine import Service  # noqa: E402
from app.storage import Storage  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def fleet_body() -> dict:
    """Three deployments: d1 (t1, windows [0]), d2 (t2, [0, 3]), d3 (t1, every day)."""
    return {
        "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
             "windows": [0, 1, 2, 3, 4, 5, 6]}],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


class Client:
    """Calls the service as HTTP would; answers (status, parsed body or None)."""

    def __init__(self, folder: pathlib.Path, policy: str = "optimized"):
        self.folder, self.policy = folder, policy
        self.count = 0
        self.open()

    def open(self):
        self.storage = Storage(str(self.folder / "exposure.db"))
        self.service = Service(self.storage, self.policy)
        self.service.load()

    def restart(self):
        """Drop the process state and reload from disk, as after a kill."""
        self.storage.close()
        self.open()

    def call(self, method, path, body=None, token=None, key="auto", raw=None, query=""):  # pylint: disable=too-many-arguments
        headers = {}
        if token is not None:
            headers["authorization"] = f"Bearer {token}"
        if method == "POST" and key is not None:
            if key == "auto":
                self.count += 1
                key = f"k{self.count}"
            headers["idempotency-key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, text, kind = self.service.handle(method, path, query, headers, data)
        if text and kind.startswith("text/html"):
            return status, text
        return status, (json.loads(text) if text else None)

    def post(self, path, body, token, key="auto"):
        return self.call("POST", path, body, token, key)

    def get(self, path, token, query=""):
        return self.call("GET", path, token=token, query=query)


@pytest.fixture
def api(tmp_path):
    client = Client(tmp_path)
    assert client.call("POST", "/_test/reset", fleet_body())[0] == 204
    yield client
    client.storage.close()
