"""Plans the writes that make ``netrecon-cf check`` pass, then applies them: Access, then the tunnels, DNS last.

One plan covers every app. They're planned in turn against a copy of the
configuration that includes the earlier ones' ingress rules, as a tunnel's rules
are written all at once.

With ``--deploy``, it also sets up the deploy application CI deploys netrecon
through (#283): a service token, an application for netrecon's deploy path that
lets in only that token, and the tunnel's Access check for its AUD. With
``--ssh``, it then passes the new token to netrecon's host with ``sudo
netrecon-upgrade``. Last, it stores the token in GitHub's ``deploy`` environment
with ``gh secret set``, as Cloudflare shows the secret only once. It refreshes a
token that expires soon. If the
account has no notification for expiring service tokens, it adds one that emails
netrecon's users.

With ``--rest-api``, it sets up the REST API's application (#303) the same way,
except that it lets in netrecon's users too, and writes the token's secret to a
file under ``local/`` instead of GitHub.

A published app's service tokens (#285) are let in by a Service Auth policy on
its own Access application. Tokens are found by name, and any that don't exist
are created first. Their secrets, and rotated ones, are written to files under
``local/`` as Cloudflare shows them only once. An app with service token paths
(#296) lets them in only there: each path gets an Access application of its
own with that policy, as the deploy path does, and the hostname's has none.

With ``--health-token``, it also creates the read-only API token for netrecon's
Health page (``health_token``), and passes it to the host with the same command.
"""

import argparse
import shlex
import subprocess
import sys
from collections.abc import Collection, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from netrecon.cloudflare import (
    app_auds,
    app_tokens,
    check,
    deploy,
    dump,
    health_token,
    rest_api,
    service_tokens,
    token_paths,
)
from netrecon.cloudflare.api import Client, CloudflareError, JSONObject
from netrecon.cloudflare.app_tokens import TokenChange
from netrecon.cloudflare.published import ORIGIN, App, TokenPath

APP_ID = "{app_id}"
# src/netrecon/cloudflare/apply.py -> the checkout's root, whose GitHub repository gh sets secrets in.
REPO_ROOT = Path(__file__).resolve().parents[3]
GITHUB_ENVIRONMENT = "deploy"
DEPLOY_NAME = "netrecon deploy"
REST_API_NAME = "netrecon REST API"
# The file under app_tokens.SECRETS_DIR that the REST API token's secret is written to, without .env.
REST_API_SECRET = "netrecon-rest-api"
ALERT_NAME = "Expiring Access service tokens"
SERVICE_AUTH_NAME = "netrecon service tokens"


@dataclass
class Change:
    description: str
    method: str
    path: str
    payload: JSONObject
    # The hostname whose new Access application this creates, or whose id its path needs.
    host: str = ""
    # The service tokens whose ids make up the payload's include rules, as new tokens' ids aren't known yet.
    token_names: tuple[str, ...] = ()


@dataclass
class TunnelChange:
    """New ingress rules for one tunnel, for every app it serves."""

    path: str
    label: str
    # The configuration they replace, to notice someone else's change before writing.
    old: JSONObject | None
    # The working copy's configuration, which each app's planning adds to.
    configuration: JSONObject
    routes: list[str] = field(default_factory=list)
    # Rules' originRequest.access by hostname, whose audTag waits for a new Access application's AUD.
    pending: dict[str, JSONObject] = field(default_factory=dict)
    # And those whose audTag waits for a new path's application's AUD, with that application's domain.
    path_pending: list[tuple[JSONObject, str]] = field(default_factory=list)


@dataclass
class DeployChange:
    """The deploy application's changes: create it all, or refresh or rotate its tokens, and the expiry alert."""

    hostname: str
    create: bool = False
    refresh: list[service_tokens.Token] = field(default_factory=list)
    rotate: service_tokens.Token | None = None
    # Who Cloudflare's expiring service token alert emails, if it needs creating.
    alert_emails: list[str] = field(default_factory=list)

    def descriptions(self) -> list[str]:
        """The changes in Cloudflare, made before the tunnels'."""
        if self.create:
            lines = [
                f"create service token {DEPLOY_NAME} {self.hostname}",
                f"create Access application {deploy.domain(self.hostname)}",
                f'create Access policy "{DEPLOY_NAME}": service auth for that token only',
            ]
        else:
            lines = [f"refresh service token {t.label} (expires {t.expires_at:%Y-%m-%d})" for t in self.refresh]
        if self.rotate is not None:
            lines.append(f"rotate service token {self.rotate.label}'s secret")
        if self.alert_emails:
            lines.append(f'create notification "{ALERT_NAME}": email {", ".join(self.alert_emails)}')
        return lines

    def host_flags(self) -> list[str]:
        """The install flags netrecon's host needs for a new deploy application, without their values."""
        return ["--cf-deploy-aud=...", "--cf-deploy-client-ids=..."] if self.create else []

    def last(self) -> list[str]:
        """What follows telling netrecon's host: telling GitHub about a new secret."""
        if self.create or self.rotate is not None:
            return [
                f"set GitHub secrets DEPLOY_HOSTNAME, DEPLOY_CLIENT_ID and DEPLOY_CLIENT_SECRET in {GITHUB_ENVIRONMENT}"
            ]
        return []


@dataclass
class RestApiChange:
    """The REST API application's changes: create it all, or its users' policy, refresh or rotate its tokens."""

    hostname: str
    emails: tuple[str, ...]
    create: bool = False
    # Changes to the existing application's policy for netrecon's users.
    people: list[Change] = field(default_factory=list)
    refresh: list[service_tokens.Token] = field(default_factory=list)
    rotate: service_tokens.Token | None = None
    alert_emails: list[str] = field(default_factory=list)

    def descriptions(self) -> list[str]:
        """The changes in Cloudflare, made before the tunnels'."""
        if self.create:
            lines = [
                f"create service token {REST_API_NAME} {self.hostname}",
                f"create Access application {rest_api.domain(self.hostname)}",
                f'create Access policy "netrecon": allow {", ".join(self.emails)}',
                f'create Access policy "{REST_API_NAME}": service auth for that token only',
            ]
        else:
            lines = [change.description for change in self.people]
            lines += [f"refresh service token {t.label} (expires {t.expires_at:%Y-%m-%d})" for t in self.refresh]
        if self.rotate is not None:
            lines.append(f"rotate service token {self.rotate.label}'s secret")
        if self.alert_emails:
            lines.append(f'create notification "{ALERT_NAME}": email {", ".join(self.alert_emails)}')
        return lines

    def host_flags(self) -> list[str]:
        """The install flags netrecon's host needs for a new REST API application, without their values."""
        return ["--cf-rest-api-aud=...", "--cf-rest-api-client-ids=..."] if self.create else []

    def last(self) -> list[str]:
        """What follows telling netrecon's host: writing a new secret."""
        if self.create or self.rotate is not None:
            return [f"write the REST API token's secret to {app_tokens.SECRETS_DIR / REST_API_SECRET}.env"]
        return []


@dataclass
class Plan:
    access: list[Change] = field(default_factory=list)
    tunnels: dict[str, TunnelChange] = field(default_factory=dict)
    dns: list[Change] = field(default_factory=list)
    deploy: DeployChange | None = None
    rest_api: RestApiChange | None = None
    tokens: TokenChange = field(default_factory=TokenChange)
    health: health_token.HealthTokenChange | None = None
    # netrecon's host, to pass new tokens' install flags to over SSH.
    ssh_host: str | None = None
    # Published apps whose AUD to save in netrecon once their Access applications exist.
    auds: list[str] = field(default_factory=list)

    def host_flags(self) -> list[str]:
        """The install flags netrecon's host needs, without their values."""
        flags = self.deploy.host_flags() if self.deploy is not None else []
        flags += self.rest_api.host_flags() if self.rest_api is not None else []
        return flags + (["--cf-api-token=..."] if self.health is not None else [])

    def descriptions(self) -> list[str]:
        tunnels = [f"update tunnel {t.label}: {route}" for t in self.tunnels.values() for route in t.routes]
        deploys, last = (self.deploy.descriptions(), self.deploy.last()) if self.deploy is not None else ([], [])
        if self.rest_api is not None:
            deploys += self.rest_api.descriptions()
            last += self.rest_api.last()
        healths, deletes = (self.health.descriptions(), self.health.last()) if self.health is not None else ([], [])
        host = []
        if flags := self.host_flags():
            where = f"on {self.ssh_host}" if self.ssh_host else "(printed, without --ssh)"
            host.append(f"run sudo netrecon-upgrade {' '.join(flags)} {where}")
        changes = (
            self.tokens.descriptions()
            + [c.description for c in self.access]
            + deploys
            + healths
            + tunnels
            + [c.description for c in self.dns]
        )
        auds = [f"save AUD of {name} {f'on {self.ssh_host}' if self.ssh_host else 'in netrecon'}" for name in self.auds]
        return changes + host + deletes + last + self.tokens.last() + auds


def _covers(app: Mapping[str, Any], host: str) -> bool:
    return app.get("type") not in check.SKIPPED_APP_TYPES and any(
        check.match_entry(entry, host) for entry in dump.app_domains(app)
    )


def _plan_app(
    raw: JSONObject, apps: str, host: str, name: str
) -> tuple[list[Change], str, list[JSONObject], Mapping[str, Any] | None]:
    """The change creating an application for ``host`` if needed, its policies' path, its policies and the app."""
    result, app = check.check_access_app({"access_apps": raw["apps"]}, host)
    if app is not None:
        return [], f"{apps}/{app['id']}/policies", app["policies"], app
    if any(_covers(a, host) for a in raw["apps"]):
        raise CloudflareError(result.detail)
    payload = {"type": "self_hosted", "domain": host, "name": name}
    return (
        [Change(f"create Access application {host}", "POST", apps, payload, host)],
        f"{apps}/{APP_ID}/policies",
        [],
        None,
    )


def _granting_policy(raw: JSONObject, app: Mapping[str, Any] | None, policies: list[JSONObject]) -> JSONObject:
    """The one allow or bypass policy to replace, or an empty dict to create one."""
    candidates = [p for p in policies if p.get("decision") != "deny" and not service_tokens.is_service_auth(p)]
    if len(candidates) > 1:
        raise CloudflareError("several allow policies; edit by hand")
    if not candidates:
        return {}
    old = candidates[0]
    if old.get("decision") not in ("allow", "bypass"):
        raise CloudflareError(f'unsupported decision in policy "{check.policy_name(old)}"; edit by hand')
    _require_unshared(raw, app, old)
    return old


def _require_unshared(raw: JSONObject, app: Mapping[str, Any] | None, policy: JSONObject) -> None:
    """Refuse to edit a policy another application uses too."""
    shared = any(policy.get("id") == p.get("id") for a in raw["apps"] if a is not app for p in a["policies"])
    if policy.get("reusable") or shared:
        raise CloudflareError(f'reusable policy "{check.policy_name(policy)}"; edit by hand')


def _require_own_app(app: Mapping[str, Any], host: str) -> None:
    if app.get("type") != "self_hosted" or any(dump.host(d) != host for d in dump.app_domains(app)):
        raise CloudflareError(f"Access application {check.label(app)} is shared or not self-hosted; edit by hand")


def _next_precedence(policies: list[JSONObject]) -> int:
    """Access needs a distinct precedence for each of an application's policies."""
    taken = [p["precedence"] for p in policies if isinstance(p.get("precedence"), int)]
    return max(taken, default=0) + 1


def _access(raw: JSONObject, base: str, target: App, tokens: TokenChange) -> list[Change]:
    """The changes to the app's Access application and its policies: the allow policy, then Service Auth."""
    host = target.hostname
    changes, path, policies, app = _plan_app(raw, base + "/access/apps", host, target.name or f"netrecon {host}")
    if app is None or check.check_policies(app, set(target.emails)).status != check.OK:
        if app is not None:
            _require_own_app(app, host)
        changes += _allow_policy(raw, target, path, policies, app)
    taken = [*policies, *(change.payload for change in changes)]
    # The paths' applications come first, so their tokens never lose access.
    paths = [change for token_path in target.paths for change in _token_path(raw, base, target, token_path, tokens)]
    auth = _service_auth(raw, target.service_tokens, host, path, policies, app, taken, tokens)
    if auth and app is not None:
        _require_own_app(app, host)
    return changes + paths + auth


def _token_path(raw: JSONObject, base: str, target: App, token_path: TokenPath, tokens: TokenChange) -> list[Change]:
    """The changes to the application for one of the app's service token paths, which lets in only its tokens."""
    path, names = token_path.path, token_path.tokens
    domain = token_paths.domain(target.hostname, path)
    apps = token_paths.find_apps(raw, target.hostname, path)
    if len(apps) > 1:
        raise CloudflareError(f"multiple Access applications cover {domain}; edit by hand")
    if not apps:
        payload = {"type": "self_hosted", "domain": domain, "name": f"{target.name} {path}"}
        create = Change(f"create Access application {domain}", "POST", f"{base}/access/apps", payload, domain)
        policies_path = f"{base}/access/apps/{APP_ID}/policies"
        return [create, *_service_auth(raw, names, domain, policies_path, [], None, [], tokens)]
    app = apps[0]
    policies: list[JSONObject] = app["policies"]
    if app.get("type") != "self_hosted" or not all(service_tokens.is_service_auth(p) for p in policies):
        raise CloudflareError(f"Access application {check.label(app)} isn't service auth only; edit by hand")
    return _service_auth(
        raw, names, domain, f"{base}/access/apps/{app['id']}/policies", policies, app, policies, tokens
    )


def _allow_policy(
    raw: JSONObject, target: App, path: str, policies: list[JSONObject], app: Mapping[str, Any] | None
) -> list[Change]:
    """The change creating or replacing the policy that allows the app's emails."""
    host, emails = target.hostname, set(target.emails)
    old = _granting_policy(raw, app, policies)
    policy = {
        "name": old.get("name") or "netrecon",
        "decision": "allow",
        "precedence": old["precedence"] if "precedence" in old else _next_precedence(policies),
        "include": [{"email": {"email": email}} for email in target.emails],
        "exclude": [],
        "require": [],
    }
    verdict = check.check_policies({"policies": [p for p in policies if p is not old] + [policy]}, emails)
    if verdict.status != check.OK:
        raise CloudflareError(verdict.detail)
    allow = f"allow {', '.join(target.emails)}"
    if not old:
        return [Change(f'create Access policy "{policy["name"]}": {allow}', "POST", path, policy, host)]
    dropped = "; drops its require and exclude rules" if old.get("require") or old.get("exclude") else ""
    removed = check.include_emails(old) - emails
    removes = f"; removes {', '.join(sorted(removed))}" if removed else ""
    description = f'replace Access policy "{policy["name"]}": {allow}{removes}{dropped}'
    return [Change(description, "PUT", f"{path}/{old['id']}", policy)]


def _service_auth(
    raw: JSONObject,
    names: Sequence[str],
    host: str,
    path: str,
    policies: list[JSONObject],
    app: Mapping[str, Any] | None,
    taken: list[JSONObject],
    tokens: TokenChange,
) -> list[Change]:
    """The change to the Service Auth policy letting in ``names``, noting them in ``tokens``.

    ``host`` is the domain of the application the policies are on, whose id ``path`` may wait for.
    """
    for name in names:
        tokens.add(raw, name)
    olds = [p for p in policies if service_tokens.is_service_auth(p)]
    if len(olds) > 1:
        raise CloudflareError("several service auth policies; edit by hand")
    old = olds[0] if olds else {}
    if old:
        _require_unshared(raw, app, old)
    label = check.policy_name(old) if old else SERVICE_AUTH_NAME
    if not names:
        return (
            [Change(f'delete Access policy "{label}": service auth', "DELETE", f"{path}/{old['id']}", {})]
            if old
            else []
        )
    ids, problems = service_tokens.policy_token_ids(old) if old else ([], [])
    wanted = {tokens.ids[name] for name in names if name in tokens.ids}
    if old and not problems and len(wanted) == len(names) and set(ids) == wanted:
        return []
    policy: JSONObject = {
        "name": label,
        "decision": service_tokens.NON_IDENTITY,
        "precedence": old["precedence"] if "precedence" in old else _next_precedence(taken),
        "include": [],
        "exclude": [],
        "require": [],
    }
    allow = f"service auth for {', '.join(names)}"
    if not old:
        return [Change(f'create Access policy "{label}": {allow}', "POST", path, policy, host, tuple(names))]
    known = service_tokens.tokens(raw)
    removed = sorted(known[i].label if i in known else i for i in set(ids) - wanted)
    removes = f"; removes {', '.join(removed)}" if removed else ""
    description = f'replace Access policy "{label}": {allow}{removes}'
    return [Change(description, "PUT", f"{path}/{old['id']}", policy, host, tuple(names))]


def _serves(tunnel: Mapping[str, Any], hosts: Collection[str]) -> bool:
    rules = check.ingress_rules(tunnel)
    return any(check.deciding_rule(rules, host)[0] for host in hosts)


def _tunnel(raw: JSONObject, target: App, wanted: str | None, own_hosts: Collection[str]) -> JSONObject:
    """The tunnel serving the app, or else the ``wanted`` one, the only one or the one serving netrecon."""
    host = target.hostname
    result, matched, _ = check.check_tunnel_ingress(raw, host, target.port, target.origin)
    remote: list[JSONObject] = [t for t in raw["tunnels"] if t.get("configuration") is not None]
    if matched is None and any(_serves(t, [host]) for t in remote):
        raise CloudflareError(result.detail)
    named = [t for t in remote if wanted is None or wanted in (t["id"], t.get("name"))]
    options = named if matched is None else [t for t in remote if t is matched]
    if not named or not options:
        raise CloudflareError("no matching remotely managed tunnel")
    if len(options) > 1:
        options = [t for t in options if _serves(t, own_hosts)] or options
    if len(options) > 1:
        labels = ", ".join(sorted(check.label(t) for t in options))
        raise CloudflareError(f"several remotely managed tunnels; use --tunnel: {labels}")
    return options[0]


def _route_rule(rules: list[JSONObject], host: str) -> JSONObject:
    """The ingress rule for ``host``, added ahead of the wildcard or catch-all rule serving it now."""
    if not rules:
        rules.append({"service": "http_status:404"})
    _, matched = check.deciding_rule(rules, host)
    rule: JSONObject = matched if isinstance(matched, dict) else {}
    if dump.norm_host(rule.get("hostname", "")) == host:
        return rule
    pos = next((i for i, r in enumerate(rules) if r is rule), len(rules) - 1)
    new = deepcopy(rule) if rule.get("hostname") else {"originRequest": deepcopy(rule.get("originRequest") or {})}
    new["hostname"] = host
    rules.insert(pos, new)
    return new


def _set_service(rule: JSONObject, target: App) -> None:
    origin = target.origin or urlsplit(rule.get("service", "")).hostname or "localhost"
    if not ORIGIN.fullmatch(origin):
        raise CloudflareError(f"bad origin host: {origin}; give an origin")
    rule["service"] = f"http://{origin}:{target.port}"


def _set_access(
    rule: JSONObject, raw: JSONObject, report: check.CheckReport, new_app: bool, others: Sequence[str]
) -> JSONObject:
    auth_domain = (raw.get("organization") or {}).get("auth_domain") or ""
    team = dump.host(auth_domain).removesuffix(check.CF_ACCESS_SUFFIX)
    if not team:
        raise CloudflareError("no Zero Trust team domain")
    if not report.aud and not new_app:
        raise CloudflareError("Access application has no AUD")
    access: JSONObject = {"required": True, "teamName": team, "audTag": deploy.audiences(report.aud or "", *others)}
    rule.setdefault("originRequest", {})["access"] = access
    return access


def _tunnel_change(plan: Plan, tunnel: JSONObject, base: str) -> TunnelChange:
    """The plan's change to ``tunnel``, made when first needed, from the configuration as it was."""
    if tunnel["id"] not in plan.tunnels:
        configuration = tunnel["configuration"]
        path = f"{base}/cfd_tunnel/{tunnel['id']}/configurations"
        old = deepcopy(configuration.get("config"))
        plan.tunnels[tunnel["id"]] = TunnelChange(path, check.label(tunnel), old, configuration)
    return plan.tunnels[tunnel["id"]]


def _ingress(
    plan: Plan, tunnel: JSONObject, base: str, target: App, raw: JSONObject, report: check.CheckReport
) -> None:
    """Edits the app's rule in the working copy's ``tunnel``, and records the change in ``plan``."""
    failed = {r.name for r in report.results if r.status == check.FAILED}
    if not failed & {check.TUNNEL_INGRESS, check.TUNNEL_ACCESS}:
        return
    host, configuration = target.hostname, tunnel["configuration"]
    change = _tunnel_change(plan, tunnel, base)
    config = configuration["config"] = configuration.get("config") or {}
    config["ingress"] = config.get("ingress") or []
    rule = _route_rule(config["ingress"], host)
    if check.TUNNEL_INGRESS in failed:
        _set_service(rule, target)
    route = f"{host} -> {rule.get('service')}"
    # A published app's new route gets the Access check too.
    if check.TUNNEL_ACCESS in failed or (target.name and not check.access_enabled(rule)):
        others = check.path_audiences(raw, host, [path.path for path in target.paths])
        access = _set_access(rule, raw, report, check.ACCESS_APP in failed, others)
        if not report.aud:
            change.pending[host] = access
        route += f", Access check for team {access['teamName']}"
    change.routes.append(route)


def _dns(raw: JSONObject, host: str, tunnel: JSONObject) -> list[Change]:
    zone = dump.zone_for(raw["zones"], host)
    if zone is None:
        raise CloudflareError(f"no DNS zone for {host}")
    records = [r for r in zone["dns_records"] if dump.norm_host(r["name"]) == host]
    if check.check_dns({"dns_records": records}, host, tunnel).status == check.OK:
        return []
    if len(records) > 1 or (records and records[0]["type"] not in ("A", "AAAA", "CNAME")):
        raise CloudflareError(f"conflicting DNS records for {host}; edit by hand")
    target = tunnel["id"] + dump.TUNNEL_SUFFIX
    payload = {"type": "CNAME", "name": host, "content": target, "proxied": True, "ttl": 1}
    path = f"/zones/{zone['id']}/dns_records"
    if records:
        return [Change(f"update DNS: {host} CNAME {target} (proxied)", "PATCH", f"{path}/{records[0]['id']}", payload)]
    return [Change(f"create DNS: {host} CNAME {target} (proxied)", "POST", path, payload)]


def _created(created: Mapping[str, JSONObject], host: str, key: str) -> str:
    """The id or AUD of the Access application just created for ``host``."""
    value = created.get(host, {}).get(key)
    if not value:
        raise CloudflareError(f"new Access application has no {'AUD' if key == 'aud' else key}")
    return str(value)


def _update_tunnel(client: Client, change: TunnelChange, created: Mapping[str, JSONObject]) -> None:
    for host, access in change.pending.items():
        access["audTag"][0] = _created(created, host, "aud")
    for access, domain in change.path_pending:
        access["audTag"].append(_created(created, domain, "aud"))
    current = client.get(change.path)
    if not current or current.get("config") != change.old:
        raise CloudflareError("tunnel configuration changed; run apply again")
    client.write("PUT", change.path, {"config": change.configuration["config"]})


def _execute(client: Client, plan: Plan, base: str) -> None:
    # Secrets are saved even if a later write fails, as Cloudflare never shows them again.
    secrets: list[tuple[str, JSONObject]] = []
    try:
        ids = app_tokens.execute(client, plan.tokens, base, secrets)
        _execute_rest(client, plan, base, ids)
    finally:
        for name, token in secrets:
            app_tokens.save_secret(name, token)


def _execute_rest(client: Client, plan: Plan, base: str, token_ids: Mapping[str, str]) -> None:
    created: dict[str, JSONObject] = {}
    for change in plan.access:
        path = change.path
        if APP_ID in path:
            path = path.replace(APP_ID, _created(created, change.host, "id"))
        if change.token_names:
            change.payload["include"] = [{"service_token": {"token_id": token_ids[n]}} for n in change.token_names]
        result = client.write(change.method, path, change.payload)
        if path.endswith("/apps"):
            created[change.host] = result
    # New secrets go to GitHub last, once netrecon's host trusts the token, so a deploy can't start too early.
    # They go there even if a write fails, as Cloudflare never shows them again.
    secrets: list[JSONObject] = []
    rest_api_secrets: list[JSONObject] = []
    try:
        if plan.deploy is not None:
            _execute_deploy(client, plan.deploy, base, created, secrets)
        if plan.rest_api is not None:
            _execute_rest_api(client, plan.rest_api, base, created, rest_api_secrets)
        for tunnel in plan.tunnels.values():
            _update_tunnel(client, tunnel, created)
        for change in plan.dns:
            client.write(change.method, change.path, change.payload)
        # Created last, so a failed write leaves no unused token.
        if plan.health is not None:
            health_token.create(client, plan.health)
        if plan.host_flags():
            _configure_host(plan, created, secrets, rest_api_secrets)
        if plan.health is not None:
            health_token.delete_old(client, plan.health)
    finally:
        for token in rest_api_secrets:
            app_tokens.save_secret(REST_API_SECRET, token)
        if plan.deploy is not None:
            for token in secrets:
                _store_token(plan.deploy.hostname, token)


def configure_host(host: str, flags: Sequence[str]) -> None:
    """Run ``sudo netrecon-upgrade`` with ``flags`` on ``host`` over SSH, with a terminal for sudo."""
    command = ["ssh", "-t", "--", host, shlex.join(["sudo", "netrecon-upgrade", *flags])]
    try:
        result = subprocess.run(command, check=False)
    except FileNotFoundError:
        raise CloudflareError("ssh: command not found") from None
    if result.returncode:
        raise CloudflareError(f"{host}: netrecon-upgrade failed (exit {result.returncode})")


def _configure_host(
    plan: Plan,
    created: Mapping[str, JSONObject],
    secrets: Sequence[JSONObject],
    rest_api_secrets: Sequence[JSONObject] = (),
) -> None:
    """Pass new tokens to netrecon's host, or print the command without --ssh.

    Over SSH, it prints the health token's secret only if the command fails, for running by hand.
    """
    flags, shown = [], []
    if plan.deploy is not None and plan.deploy.create:
        flags += [
            f"--cf-deploy-aud={_created(created, deploy.domain(plan.deploy.hostname), 'aud')}",
            f"--cf-deploy-client-ids={secrets[0].get('client_id')}",
        ]
        shown += flags
    if plan.rest_api is not None and plan.rest_api.create:
        rest_api_flags = [
            f"--cf-rest-api-aud={_created(created, rest_api.domain(plan.rest_api.hostname), 'aud')}",
            f"--cf-rest-api-client-ids={rest_api_secrets[0].get('client_id')}",
        ]
        flags += rest_api_flags
        shown += rest_api_flags
    if plan.health is not None:
        flags.append(f"--cf-api-token={plan.health.value}")
        shown.append("--cf-api-token=...")
    command = shlex.join(["sudo", "netrecon-upgrade", *flags])
    if plan.ssh_host is None:
        print(f"on netrecon's host, run: {command}")
        return
    print(f"{plan.ssh_host}: {shlex.join(['sudo', 'netrecon-upgrade', *shown])}")
    try:
        configure_host(plan.ssh_host, flags)
    except CloudflareError as e:
        raise CloudflareError(f"{e}; run {command} there") from e


def set_github_secret(name: str, value: str) -> None:
    """Store ``value`` as ``name`` in the checkout's repository's deploy environment, passing it on stdin."""
    command = ["gh", "secret", "set", name, "--env", GITHUB_ENVIRONMENT]
    try:
        result = subprocess.run(command, input=value, text=True, cwd=REPO_ROOT, capture_output=True, check=False)
    except FileNotFoundError:
        raise CloudflareError("gh: command not found") from None
    if result.returncode:
        detail = (result.stderr or result.stdout).strip() or f"exit {result.returncode}"
        raise CloudflareError(f"gh secret set {name}: {detail}")


def _store_token(hostname: str, token: JSONObject) -> None:
    """Store a new or rotated token in GitHub, as Cloudflare never shows its secret again."""
    client_id = token.get("client_id")
    secret = token.get("client_secret")
    if not isinstance(client_id, str) or not isinstance(secret, str) or not client_id or not secret:
        raise CloudflareError("service token has no client ID or secret")
    try:
        set_github_secret("DEPLOY_HOSTNAME", hostname)
        set_github_secret("DEPLOY_CLIENT_ID", client_id)
        set_github_secret("DEPLOY_CLIENT_SECRET", secret)
    except CloudflareError as e:
        raise CloudflareError(f"{e}; fix it, then run apply --deploy --rotate-deploy-token") from e
    print(f"stored the deploy secrets in GitHub environment {GITHUB_ENVIRONMENT}")


def _execute_deploy(
    client: Client, change: DeployChange, base: str, created: dict[str, JSONObject], secrets: list[JSONObject]
) -> None:
    """Make the deploy application's changes, adding each new secret to ``secrets`` for storing."""
    tokens = f"{base}/access/service_tokens"
    if change.create:
        name = f"{DEPLOY_NAME} {change.hostname}"
        token = client.write("POST", tokens, {"name": name, "duration": service_tokens.TOKEN_DURATION})
        secrets.append(token)
        domain = deploy.domain(change.hostname)
        app = client.write("POST", f"{base}/access/apps", {"type": "self_hosted", "domain": domain, "name": name})
        created[domain] = app
        policy = {
            "name": DEPLOY_NAME,
            "decision": service_tokens.NON_IDENTITY,
            "precedence": 1,
            "include": [{"service_token": {"token_id": _created({"": token}, "", "id")}}],
            "exclude": [],
            "require": [],
        }
        client.write("POST", f"{base}/access/apps/{_created(created, domain, 'id')}/policies", policy)
    for expiring in change.refresh:
        client.write("POST", f"{tokens}/{expiring.id}/refresh", {})
    if change.rotate is not None:
        secrets.append(client.write("POST", f"{tokens}/{change.rotate.id}/rotate", {}))
    if change.alert_emails:
        _create_alert(client, base, change.alert_emails)


def _execute_rest_api(
    client: Client, change: RestApiChange, base: str, created: dict[str, JSONObject], secrets: list[JSONObject]
) -> None:
    """Make the REST API application's changes, adding each new secret to ``secrets`` for saving."""
    tokens = f"{base}/access/service_tokens"
    if change.create:
        name = f"{REST_API_NAME} {change.hostname}"
        token = client.write("POST", tokens, {"name": name, "duration": service_tokens.TOKEN_DURATION})
        secrets.append(token)
        domain = rest_api.domain(change.hostname)
        app = client.write("POST", f"{base}/access/apps", {"type": "self_hosted", "domain": domain, "name": name})
        created[domain] = app
        policies = f"{base}/access/apps/{_created(created, domain, 'id')}/policies"
        people = {
            "name": "netrecon",
            "decision": "allow",
            "precedence": 1,
            "include": [{"email": {"email": email}} for email in change.emails],
            "exclude": [],
            "require": [],
        }
        client.write("POST", policies, people)
        policy = {
            "name": REST_API_NAME,
            "decision": service_tokens.NON_IDENTITY,
            "precedence": 2,
            "include": [{"service_token": {"token_id": _created({"": token}, "", "id")}}],
            "exclude": [],
            "require": [],
        }
        client.write("POST", policies, policy)
    for people_change in change.people:
        client.write(people_change.method, people_change.path, people_change.payload)
    for expiring in change.refresh:
        client.write("POST", f"{tokens}/{expiring.id}/refresh", {})
    if change.rotate is not None:
        secrets.append(client.write("POST", f"{tokens}/{change.rotate.id}/rotate", {}))
    if change.alert_emails:
        _create_alert(client, base, change.alert_emails)


def _create_alert(client: Client, base: str, emails: Sequence[str]) -> None:
    """Create the notification that emails ``emails`` about service tokens about to expire."""
    alert = {
        "name": ALERT_NAME,
        "alert_type": service_tokens.EXPIRY_ALERT_TYPE,
        "enabled": True,
        "mechanisms": {"email": [{"id": email} for email in emails]},
    }
    client.write("POST", f"{base}/alerting/v3/policies", alert)


def _alert_emails(plan: Plan, raw: JSONObject, target: App) -> list[str]:
    """Who a new expiry notification should email, if the account has none and the plan doesn't add one yet."""
    policies = raw.get("alert_policies")
    if policies is None or service_tokens.has_expiry_alert(policies):
        return []
    if plan.deploy is not None and plan.deploy.alert_emails:
        return []
    return list(target.emails)


def _plan_rest_api(plan: Plan, raw: JSONObject, target: App, base: str, *, rotate: bool) -> None:
    """The REST API application's changes for netrecon at ``target``, in ``plan``."""
    host = target.hostname
    apps = rest_api.find_apps(raw, host)
    if len(apps) > 1:
        raise CloudflareError(f"multiple Access applications cover {rest_api.domain(host)}; edit by hand")
    alert_emails = _alert_emails(plan, raw, target)
    if not apps:
        plan.rest_api = RestApiChange(host, target.emails, create=True, alert_emails=alert_emails)
        _accept_new_path(plan, raw, target, base, rest_api.PATH, "the REST API application")
        return
    app = apps[0]
    found = rest_api.drift(raw, host, now=datetime.now(UTC))
    if found.problems:
        raise CloudflareError(f"REST API application: {'; '.join(found.problems)}; edit by hand")
    change = RestApiChange(host, target.emails, refresh=found.expiring, alert_emails=alert_emails)
    if check.check_policies(app, set(target.emails)).status != check.OK:
        path = f"{base}/access/apps/{app['id']}/policies"
        change.people = _allow_policy(raw, target, path, app["policies"], app)
    if rotate:
        if len(found.allowed) != 1:
            raise CloudflareError("REST API application lets in several service tokens; rotate by hand")
        change.rotate = found.allowed[0]
    if change.descriptions() or change.last():
        plan.rest_api = change


def _plan_deploy(plan: Plan, raw: JSONObject, target: App, base: str, *, rotate: bool) -> None:
    """The deploy application's changes for netrecon at ``target``, in ``plan``."""
    host = target.hostname
    apps = deploy.find_apps(raw, host)
    if len(apps) > 1:
        raise CloudflareError(f"multiple Access applications cover {deploy.domain(host)}; edit by hand")
    alert_emails = _alert_emails(plan, raw, target)
    if not apps:
        plan.deploy = DeployChange(host, create=True, alert_emails=alert_emails)
        _accept_new_path(plan, raw, target, base, deploy.PATH, "the deploy application")
        return
    now = datetime.now(UTC)
    found = deploy.drift(raw, host, now=now)
    if found.problems:
        raise CloudflareError(f"deploy application: {'; '.join(found.problems)}; edit by hand")
    change = DeployChange(host, refresh=found.expiring, alert_emails=alert_emails)
    if rotate:
        if len(found.allowed) != 1:
            raise CloudflareError("deploy application lets in several service tokens; rotate by hand")
        change.rotate = found.allowed[0]
    if change.descriptions() or change.last():
        plan.deploy = change


def _accept_new_path(plan: Plan, raw: JSONObject, target: App, base: str, path: str, what: str) -> None:
    """Have the tunnel's Access check for ``target`` accept the AUD of the application about to be made for ``path``."""
    host = target.hostname
    _, tunnel, rule = check.check_tunnel_ingress(raw, host, target.port, target.origin)
    access = (rule.get("originRequest") or {}).get("access") if isinstance(rule, Mapping) else None
    if isinstance(tunnel, dict) and isinstance(access, dict) and isinstance(access.get("audTag"), list):
        tunnel_change = _tunnel_change(plan, tunnel, base)
        tunnel_change.path_pending.append((access, token_paths.domain(host, path)))
        tunnel_change.routes.append(f"{host}: Access check for {what} too")


def _plan_target(
    plan: Plan, raw: JSONObject, target: App, wanted_tunnel: str | None, own_hosts: Collection[str]
) -> None:
    report = check.check_target(raw, target)
    # --deploy and --rest-api fix their applications, if anything can.
    if all(result.status == check.OK or result.name in (check.DEPLOY, check.REST_API) for result in report.results):
        return
    base = f"/accounts/{raw['account']['id']}"
    before = len(plan.descriptions())
    new_paths = [p.path for p in target.paths if not token_paths.find_apps(raw, target.hostname, p.path)]
    plan.access += _access(raw, base, target, plan.tokens)
    tunnel = _tunnel(raw, target, wanted_tunnel, own_hosts)
    _ingress(plan, tunnel, base, target, raw, report)
    for path in new_paths:
        _accept_new_path(plan, raw, target, base, path, path)
    plan.dns += _dns(raw, target.hostname, tunnel)
    # A token another app shares may already be refreshed, apply can't change an AUD,
    # and the final check shows any problem left.
    unfixable = {r.name for r in report.results if r.status == check.FAILED} <= {
        check.SERVICE_TOKENS,
        check.TOKEN_PATHS,
        check.ACCESS_AUD,
    }
    if len(plan.descriptions()) == before and not unfixable:
        raise CloudflareError("no fix for:\n" + check.format_report(report).rstrip("\n"))


def make_plan(
    raw: JSONObject,
    targets: Sequence[App],
    wanted_tunnel: str | None,
    *,
    deploy_to: App | None = None,
    rotate: bool = False,
    rest_api_to: App | None = None,
    rotate_rest_api: bool = False,
    rotate_tokens: Sequence[str] = (),
) -> Plan:
    """The changes for every app that fails its check, and for ``deploy_to``'s deploy application if given,
    and ``rest_api_to``'s REST API application.

    Any that can't be planned stops them all. ``rotate_tokens`` names published apps' tokens to rotate.
    """
    plan = Plan()
    working = deepcopy(raw)
    own_hosts = [target.hostname for target in targets if not target.name]
    for target in targets:
        try:
            _plan_target(plan, working, target, wanted_tunnel, own_hosts)
        except CloudflareError as e:
            if len(targets) == 1:
                raise
            raise CloudflareError(f"{target.hostname}: {e}") from e
    if deploy_to is not None:
        _plan_deploy(plan, working, deploy_to, f"/accounts/{raw['account']['id']}", rotate=rotate)
    if rest_api_to is not None:
        base = f"/accounts/{raw['account']['id']}"
        _plan_rest_api(plan, working, rest_api_to, base, rotate=rotate_rest_api)
    listed = {name for target in targets for name in target.all_tokens}
    for name in dict.fromkeys(rotate_tokens):
        token = app_tokens.named_token(working, name) if name in listed else None
        if token is None:
            why = "not created yet" if name in plan.tokens.create else "no published app lists it"
            raise CloudflareError(f"can't rotate service token {name}: {why}")
        plan.tokens.rotate.append(token)
    return plan


def _describe(target: App) -> str:
    where = f"{target.origin}:{target.port}" if target.origin else f"port {target.port}"
    name = f" ({target.name})" if target.name else ""
    tokens = f", service tokens {', '.join(target.service_tokens)}" if target.service_tokens else ""
    tokens += "".join(f", {path.path} for {', '.join(path.tokens)}" for path in target.paths)
    return f"{target.hostname}{name}: {where}, allow {', '.join(target.emails)}{tokens}"


def _print_plan(plan: Plan, targets: Sequence[App], account: str) -> None:
    if len(targets) == 1:
        print(f"plan for {targets[0].hostname} in account {account}:")
    else:
        print("apps:")
        for target in targets:
            print(f"  {_describe(target)}")
        print(f"plan for {len(targets)} apps in account {account}:")
    for description in plan.descriptions():
        print(f"  {description}")


def _confirmed() -> bool:
    try:
        answer = input("apply? [y/N] ")
    except EOFError:
        answer = ""
    return answer.strip().lower() in ("y", "yes")


def _add_alert_policies(client: Client, raw: JSONObject) -> None:
    """Adds the account's notification policies to ``raw``, if the API token can read them."""
    try:
        policies = client.get(f"/accounts/{raw['account']['id']}/alerting/v3/policies")
    except CloudflareError as e:
        print(f"netrecon-cf: {e}; expiry notification not checked", file=sys.stderr)
        return
    raw["alert_policies"] = [policy for policy in policies or [] if isinstance(policy, dict)]


def run(client: Client, args: argparse.Namespace, targets: Sequence[App]) -> int:
    """Plans and, once confirmed, applies the changes ``targets`` need: netrecon, then other apps."""
    raw = dump.fetch(client, args.account)
    own = [target for target in targets if not target.name]
    wants_deploy = args.deploy or args.rotate_deploy_token
    wants_rest_api = args.rest_api or args.rotate_rest_api_token
    wants_health = args.health_token or args.rotate_health_token
    if wants_deploy and not own:
        raise CloudflareError("--deploy needs netrecon's own hostname")
    if wants_rest_api and not own:
        raise CloudflareError("--rest-api needs netrecon's own hostname")
    if wants_health and not own:
        raise CloudflareError("--health-token needs netrecon's own hostname")
    if wants_deploy or wants_rest_api:
        _add_alert_policies(client, raw)
    plan = make_plan(
        raw,
        targets,
        args.tunnel,
        deploy_to=own[0] if wants_deploy else None,
        rotate=args.rotate_deploy_token,
        rest_api_to=own[0] if wants_rest_api else None,
        rotate_rest_api=args.rotate_rest_api_token,
        rotate_tokens=args.rotate_token,
    )
    plan.ssh_host = args.ssh
    # With --apps, the command that saves them is printed instead.
    from_file = args.apps is not None
    plan.auds = [] if from_file else app_auds.missing(targets)
    if wants_health:
        account_id = str(raw["account"]["id"])
        found = health_token.current(client, account_id, args.ssh)
        plan.health = health_token.plan(client, raw, own[0], targets, found, rotate=args.rotate_health_token)
    if not plan.descriptions():
        print("nothing to do")
        # Only with --apps, as other apps without an AUD are in the plan.
        app_auds.save(raw, targets, args.ssh, from_file=from_file)
        return check.print_reports(raw, targets)
    account = raw["account"]["id"]
    _print_plan(plan, targets, account)
    if args.dry_run:
        return 0
    if not (args.yes or _confirmed()):
        print("cancelled")
        return 1
    _execute(client, plan, f"/accounts/{account}")
    raw = dump.fetch(client, account)
    targets = app_auds.save(raw, targets, args.ssh, from_file=from_file)
    return check.print_reports(raw, targets)
