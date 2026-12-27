"""Published apps' service tokens (#285): finding them by name, and creating, refreshing and rotating them.

``apply`` plans the Service Auth policies that let them in. New and rotated
secrets are written to files under ``local/``, as Cloudflare shows them only once.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from netrecon.cloudflare import dump, service_tokens
from netrecon.cloudflare.api import Client, CloudflareError, JSONObject

# src/netrecon/cloudflare/app_tokens.py -> the checkout's root.
SECRETS_DIR = Path(__file__).resolve().parents[3] / "local" / "cloudflare" / "service-tokens"


@dataclass
class TokenChange:
    """Published apps' service tokens: the ids of those that exist, and those to create, refresh or rotate."""

    ids: dict[str, str] = field(default_factory=dict)
    create: list[str] = field(default_factory=list)
    refresh: list[service_tokens.Token] = field(default_factory=list)
    rotate: list[service_tokens.Token] = field(default_factory=list)

    def descriptions(self) -> list[str]:
        """The changes to tokens, made first, so that policies can name new ones."""
        lines = [f"create service token {name}" for name in self.create]
        lines += [f"refresh service token {t.label} (expires {t.expires_at:%Y-%m-%d})" for t in self.refresh]
        return lines + [f"rotate service token {t.label}'s secret" for t in self.rotate]

    def last(self) -> list[str]:
        return [f"write new service token secrets to {SECRETS_DIR}"] if self.create or self.rotate else []

    def add(self, raw: JSONObject, name: str) -> None:
        """Note the token called ``name``: its id, or that it needs creating, and whether it needs refreshing."""
        if name in self.ids or name in self.create:
            return
        found = named_token(raw, name)
        if found is None:
            self.create.append(name)
            return
        self.ids[name] = found.id
        if found.expires_at is not None and found.expires_at - datetime.now(UTC) <= service_tokens.EXPIRY_WARNING:
            self.refresh.append(found)


def named_token(raw: JSONObject, name: str) -> service_tokens.Token | None:
    found = service_tokens.by_name(raw).get(name, [])
    if len(found) > 1:
        raise CloudflareError(f"several service tokens named {name}; edit by hand")
    return found[0] if found else None


def execute(client: Client, change: TokenChange, base: str, secrets: list[tuple[str, JSONObject]]) -> dict[str, str]:
    """Create, refresh and rotate published apps' tokens, adding each new secret to ``secrets``; returns their ids."""
    path = f"{base}/access/service_tokens"
    ids = dict(change.ids)
    for name in change.create:
        token = client.write("POST", path, {"name": name, "duration": service_tokens.TOKEN_DURATION})
        secrets.append((name, token))
        token_id = token.get("id")
        if not isinstance(token_id, str) or not token_id:
            raise CloudflareError(f"new service token {name} has no id")
        ids[name] = token_id
    for expiring in change.refresh:
        client.write("POST", f"{path}/{expiring.id}/refresh", {})
    for rotated in change.rotate:
        secrets.append((rotated.label, client.write("POST", f"{path}/{rotated.id}/rotate", {})))
    return ids


def save_secret(name: str, token: JSONObject) -> None:
    """Write a new or rotated token's client ID and secret to a file only its owner can read."""
    client_id = token.get("client_id")
    secret = token.get("client_secret")
    if not isinstance(client_id, str) or not isinstance(secret, str) or not client_id or not secret:
        raise CloudflareError(f"service token {name} has no client ID or secret")
    path = SECRETS_DIR / f"{name}.env"
    dump.write_private(path, f"CF_ACCESS_CLIENT_ID={client_id}\nCF_ACCESS_CLIENT_SECRET={secret}\n")
    print(f"wrote {path}")
