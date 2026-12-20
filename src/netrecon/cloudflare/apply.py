"""Plans the writes that make ``netrecon-cf check`` pass, then applies them: Access, then the tunnel, DNS last."""

import argparse
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from netrecon.cloudflare import check, dump
from netrecon.cloudflare.api import Client, CloudflareError, JSONObject

APP_ID = "{app_id}"
HOSTNAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
EMAIL = re.compile(r"[^@\s*,]+@[^@\s*,]+")
ORIGIN = re.compile(r"[a-zA-Z0-9.-]+")


@dataclass
class Change:
    description: str
    method: str
    path: str
    payload: JSONObject
    # The payload's originRequest.access, whose audTag waits for a new Access application's AUD.
    pending_access: JSONObject | None = None


def _covers(app: Mapping[str, Any], host: str) -> bool:
    return app.get("type") not in check.SKIPPED_APP_TYPES and any(
        check.match_entry(entry, host) for entry in dump.app_domains(app)
    )


def _plan_app(
    raw: JSONObject, apps: str, host: str
) -> tuple[list[Change], str, list[JSONObject], Mapping[str, Any] | None]:
    """The change creating an application for ``host`` if needed, its policies' path, its policies and the app."""
    result, app = check.check_access_app({"access_apps": raw["apps"]}, host)
    if app is not None:
        return [], f"{apps}/{app['id']}/policies", app["policies"], app
    if any(_covers(a, host) for a in raw["apps"]):
        raise CloudflareError(result.detail)
    payload = {"type": "self_hosted", "domain": host, "name": f"netrecon {host}"}
    return [Change(f"create Access application {host}", "POST", apps, payload)], f"{apps}/{APP_ID}/policies", [], None


def _granting_policy(raw: JSONObject, app: Mapping[str, Any] | None, policies: list[JSONObject]) -> JSONObject:
    """The one allow or bypass policy to replace, or an empty dict to create one."""
    candidates = [p for p in policies if p.get("decision") != "deny"]
    if len(candidates) > 1:
        raise CloudflareError("several allow policies; edit by hand")
    if not candidates:
        return {}
    old = candidates[0]
    name = check.policy_name(old)
    if old.get("decision") not in ("allow", "bypass"):
        raise CloudflareError(f'unsupported decision in policy "{name}"; edit by hand')
    shared = any(old.get("id") == p.get("id") for a in raw["apps"] if a is not app for p in a["policies"])
    if old.get("reusable") or shared:
        raise CloudflareError(f'reusable policy "{name}"; edit by hand')
    return old


def _next_precedence(policies: list[JSONObject]) -> int:
    """Access needs a distinct precedence for each of an application's policies."""
    taken = [p["precedence"] for p in policies if isinstance(p.get("precedence"), int)]
    return max(taken, default=0) + 1


def _access(raw: JSONObject, base: str, host: str, emails: set[str]) -> list[Change]:
    changes, path, policies, app = _plan_app(raw, base + "/access/apps", host)
    if app is not None:
        if check.check_policies(app, emails).status == check.OK:
            return []
        if app.get("type") != "self_hosted" or any(dump.host(d) != host for d in dump.app_domains(app)):
            raise CloudflareError(f"Access application {check.label(app)} is shared or not self-hosted; edit by hand")
    old = _granting_policy(raw, app, policies)
    policy = {
        "name": old.get("name") or "netrecon",
        "decision": "allow",
        "precedence": old["precedence"] if "precedence" in old else _next_precedence(policies),
        "include": [{"email": {"email": email}} for email in sorted(emails)],
        "exclude": [],
        "require": [],
    }
    verdict = check.check_policies({"policies": [p for p in policies if p is not old] + [policy]}, emails)
    if verdict.status != check.OK:
        raise CloudflareError(verdict.detail)
    allow = f"allow {', '.join(sorted(emails))}"
    if not old:
        changes.append(Change(f'create Access policy "{policy["name"]}": {allow}', "POST", path, policy))
        return changes
    dropped = "; drops its require and exclude rules" if old.get("require") or old.get("exclude") else ""
    description = f'replace Access policy "{policy["name"]}": {allow}{dropped}'
    changes.append(Change(description, "PUT", f"{path}/{old['id']}", policy))
    return changes


def _tunnel(raw: JSONObject, host: str, args: argparse.Namespace) -> JSONObject:
    result, matched, _ = check.check_tunnel_ingress(raw, host, args.port)
    remote: list[JSONObject] = [t for t in raw["tunnels"] if t.get("configuration") is not None]
    if matched is None and any(check.deciding_rule(check.ingress_rules(t), host)[0] for t in remote):
        raise CloudflareError(result.detail)
    options = [
        t
        for t in remote
        if (matched is None or t is matched) and (args.tunnel is None or args.tunnel in (t["id"], t.get("name")))
    ]
    if not options:
        raise CloudflareError("no matching remotely managed tunnel")
    if len(options) > 1:
        raise CloudflareError("several remotely managed tunnels; use --tunnel")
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


def _set_service(rule: JSONObject, args: argparse.Namespace) -> None:
    origin = args.origin or urlsplit(rule.get("service", "")).hostname or "localhost"
    if not ORIGIN.fullmatch(origin):
        raise CloudflareError(f"bad origin host: {origin}; use --origin")
    rule["service"] = f"http://{origin}:{args.port}"


def _set_access(rule: JSONObject, raw: JSONObject, report: check.CheckReport, new_app: bool) -> JSONObject:
    auth_domain = (raw.get("organization") or {}).get("auth_domain") or ""
    team = dump.host(auth_domain).removesuffix(check.CF_ACCESS_SUFFIX)
    if not team:
        raise CloudflareError("no Zero Trust team domain")
    if not report.aud and not new_app:
        raise CloudflareError("Access application has no AUD")
    access: JSONObject = {"required": True, "teamName": team, "audTag": [report.aud]}
    rule.setdefault("originRequest", {})["access"] = access
    return access


def _ingress(
    tunnel: JSONObject, base: str, host: str, args: argparse.Namespace, raw: JSONObject, report: check.CheckReport
) -> list[Change]:
    failed = {r.name for r in report.results if r.status == check.FAILED}
    if not failed & {check.TUNNEL_INGRESS, check.TUNNEL_ACCESS}:
        return []
    config = deepcopy(tunnel["configuration"].get("config") or {})
    rule = _route_rule(config.setdefault("ingress", []), host)
    if check.TUNNEL_INGRESS in failed:
        _set_service(rule, args)
    description = f"update tunnel {check.label(tunnel)}: {host} -> {rule.get('service')}"
    pending = None
    if check.TUNNEL_ACCESS in failed:
        access = _set_access(rule, raw, report, check.ACCESS_APP in failed)
        pending = None if report.aud else access
        description += f", Access check for team {access['teamName']}"
    path = f"{base}/cfd_tunnel/{tunnel['id']}/configurations"
    return [Change(description, "PUT", path, {"config": config}, pending)]


def _dns(raw: JSONObject, host: str, tunnel: JSONObject) -> list[Change]:
    zones = [z for z in raw["zones"] if ("." + host).endswith("." + dump.norm_host(z["name"]))]
    if not zones:
        raise CloudflareError(f"no DNS zone for {host}")
    zone = max(zones, key=lambda z: len(z["name"]))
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


def _resolve(change: Change, app: JSONObject) -> str:
    """The change's path, with a new Access application's id and AUD filled in."""
    if change.pending_access is not None:
        if not app.get("aud"):
            raise CloudflareError("new Access application has no AUD")
        change.pending_access["audTag"] = [app["aud"]]
    if APP_ID not in change.path:
        return change.path
    if not app.get("id"):
        raise CloudflareError("new Access application has no id")
    return change.path.replace(APP_ID, app["id"])


def _ensure_unchanged(client: Client, path: str, tunnel: JSONObject) -> None:
    current = client.get(path)
    if not current or current.get("config") != tunnel["configuration"].get("config"):
        raise CloudflareError("tunnel configuration changed; run apply again")


def _execute(client: Client, changes: list[Change], tunnel: JSONObject) -> None:
    app: JSONObject = {}
    for change in changes:
        path = _resolve(change, app)
        if path.endswith("/configurations"):
            _ensure_unchanged(client, path, tunnel)
        result = client.write(change.method, path, change.payload)
        if path.endswith("/apps"):
            app = result


def _target(args: argparse.Namespace) -> tuple[str, set[str]]:
    host = dump.norm_host(args.hostname)
    emails = {email.strip().lower() for email in args.emails}
    if not HOSTNAME.fullmatch(host):
        raise CloudflareError(f"bad hostname: {args.hostname}")
    if bad := sorted(e for e in emails if not EMAIL.fullmatch(e)):
        raise CloudflareError(f"bad email: {', '.join(bad)}")
    return host, emails


def _check(raw: JSONObject, host: str, args: argparse.Namespace) -> check.CheckReport:
    return check.check_config(dump.normalize(raw), hostname=host, emails=args.emails, port=args.port)


def _plan(
    raw: JSONObject, host: str, emails: set[str], args: argparse.Namespace, report: check.CheckReport
) -> tuple[list[Change], JSONObject]:
    base = f"/accounts/{raw['account']['id']}"
    changes = _access(raw, base, host, emails)
    tunnel = _tunnel(raw, host, args)
    changes += _ingress(tunnel, base, host, args, raw, report)
    changes += _dns(raw, host, tunnel)
    if not changes:
        raise CloudflareError("no fix for:\n" + check.format_report(report).rstrip("\n"))
    return changes, tunnel


def _confirmed() -> bool:
    try:
        answer = input("apply? [y/N] ")
    except EOFError:
        answer = ""
    return answer.strip().lower() in ("y", "yes")


def run(client: Client, args: argparse.Namespace) -> int:
    host, emails = _target(args)
    raw = dump.fetch(client, args.account)
    report = _check(raw, host, args)
    if report.ok:
        print("nothing to do")
        print(check.format_report(report), end="")
        return 0
    changes, tunnel = _plan(raw, host, emails, args, report)
    print(f"plan for {host} in account {raw['account']['id']}:")
    for change in changes:
        print(f"  {change.description}")
    if args.dry_run:
        return 0
    if not (args.yes or _confirmed()):
        print("cancelled")
        return 1
    _execute(client, changes, tunnel)
    report = _check(dump.fetch(client, raw["account"]["id"]), host, args)
    print(check.format_report(report), end="")
    return 0 if report.ok else 1
