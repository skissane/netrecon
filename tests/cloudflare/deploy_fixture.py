"""The fake API's configuration with a deploy application and its service token."""

from datetime import datetime
from typing import Any

from tests.cloudflare.fake_api import FakeAPI

ACCOUNT = "/accounts/0123456789abcdef0123456789abcdef"
TOKENS = f"{ACCOUNT}/access/service_tokens"
CLIENT_ID = "0123456789abcdef0123456789abcdef.access"
DEPLOY_AUD = "dddd"


def add_deploy_app(fake: FakeAPI, *, expires_at: datetime) -> dict[str, Any]:
    """Adds a deploy application for netrecon.example.com, returning its policy."""
    fake.responses[f"{ACCOUNT}/access/apps"].append(
        {
            "id": "app-deploy",
            "name": "netrecon deploy",
            "domain": "netrecon.example.com/api/v1/deploy",
            "type": "self_hosted",
            "aud": DEPLOY_AUD,
        }
    )
    policy = {
        "id": "pol-deploy",
        "name": "netrecon deploy",
        "decision": "non_identity",
        "precedence": 1,
        "include": [{"service_token": {"token_id": "tok-1"}}],
        "exclude": [],
        "require": [],
    }
    fake.responses[f"{ACCOUNT}/access/apps/app-deploy/policies"] = [policy]
    fake.responses[TOKENS] = [
        {"id": "tok-1", "name": "netrecon deploy", "client_id": CLIENT_ID, "expires_at": expires_at.isoformat()}
    ]
    return policy
