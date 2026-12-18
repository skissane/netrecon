"""A fake Cloudflare API serving tests/fixtures/cloudflare/api.json."""

import json
import urllib.parse
from pathlib import Path
from typing import Any

from netrecon.cloudflare.api import BASE_URL

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "cloudflare"
TOKEN = "test-token"


def load_responses() -> dict[str, Any]:
    responses: dict[str, Any] = json.loads((FIXTURES / "api.json").read_text())
    return responses


class FakeAPI:
    """Serves each fixture's result, ignoring page and per_page (every fixture fits one page)."""

    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.responses = load_responses() if responses is None else responses
        self.requests: list[str] = []

    def __call__(self, url: str, token: str) -> tuple[int, bytes]:
        assert token == TOKEN
        assert url.startswith(BASE_URL)
        parts = urllib.parse.urlsplit(url[len(BASE_URL) :])
        query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query) if k not in ("page", "per_page")]
        key = parts.path + (f"?{urllib.parse.urlencode(query)}" if query else "")
        self.requests.append(key)
        if key not in self.responses:
            return 404, json.dumps({"success": False, "errors": [{"code": 7003, "message": "Not found"}]}).encode()
        return 200, json.dumps({"success": True, "errors": [], "result": self.responses[key]}).encode()
