"""Plan all Cloudflare writes before prompting, then publish DNS last."""

import argparse
import re
from copy import deepcopy
from dataclasses import dataclass
from urllib.parse import urlsplit

from netrecon.cloudflare import check, dump
from netrecon.cloudflare.api import Client, CloudflareError, JSONObject


@dataclass
class Change:
    description: str
    method: str
    path: str
    payload: JSONObject
    pending_access: JSONObject | None = None


def _access(raw: JSONObject, base: str, host: str, emails: set[str]) -> list[Change]:
    apps = base + "/access/apps"
    result, app = check._check_access_app({"access_apps": raw["apps"]}, host)
    changes = []
    if app is None:
        if any(
            check._match_entry(entry, host)
            for a in raw["apps"]
            if a.get("type") not in check.SKIPPED_APP_TYPES
            for entry in dump.app_domains(a)
        ):
            raise CloudflareError(result.detail)
        changes.append(
            Change(
                f"Create Access application for {host}",
                "POST",
                apps,
                {"type": "self_hosted", "domain": host, "name": f"netrecon {host}"},
            )
        )
        path = apps + "/{app_id}/policies"
        policies = []
    else:
        if check._check_policies(app, emails).status == check.OK:
            return []
        if app.get("type") != "self_hosted" or any(dump.host(d) != host for d in dump.app_domains(app)):
            raise CloudflareError("Refusing to change policies of a shared or non-self-hosted application")
        path = f"{apps}/{app['id']}/policies"
        policies = app["policies"]

    candidates = [p for p in policies if p.get("decision") != "deny"]
    if len(candidates) > 1:
        raise CloudflareError("Multiple granting policies need manual review")
    old = candidates[0] if candidates else {}
    if old and old.get("decision") not in ("allow", "bypass"):
        raise CloudflareError("Unsupported Access policy needs manual review")
    if old.get("reusable") or any(
        old.get("id") == p.get("id") for a in raw["apps"] if a is not app for p in a["policies"] if old
    ):
        raise CloudflareError("Refusing to edit a reusable Access policy")
    policy = {
        "name": old.get("name") or "netrecon",
        "decision": "allow",
        "precedence": old.get("precedence", 1),
        "include": [{"email": {"email": email}} for email in sorted(emails)],
        "exclude": [],
        "require": [],
    }
    proposed = [p for p in policies if p is not old] + [policy]
    verdict = check._check_policies({"policies": proposed}, emails)
    if verdict.status != check.OK:
        raise CloudflareError(verdict.detail)
    if old:
        path += f"/{old['id']}"
    verb = "Replace" if old else "Create"
    description = f"{verb} Access policy {policy['name']} to allow only {', '.join(sorted(emails))}"
    if old.get("require") or old.get("exclude"):
        description += " (clears existing requirements and exclusions)"
    changes.append(
        Change(
            description,
            "PUT" if old else "POST",
            path,
            policy,
        )
    )
    return changes


def _dns(raw: JSONObject, host: str, tunnel: JSONObject) -> list[Change]:
    zones = [z for z in raw["zones"] if ("." + host).endswith("." + dump.norm_host(z["name"]))]
    if not zones:
        raise CloudflareError(f"No DNS zone for {host}")
    zone = max(zones, key=lambda z: len(z["name"]))
    records = [r for r in zone["dns_records"] if dump.norm_host(r["name"]) == host]
    if check._check_dns({"dns_records": records}, host, tunnel).status == check.OK:
        return []
    if len(records) > 1 or (records and records[0]["type"] not in ("A", "AAAA", "CNAME")):
        raise CloudflareError(f"Conflicting DNS records for {host}")
    target = tunnel["id"] + dump.TUNNEL_SUFFIX
    path = f"/zones/{zone['id']}/dns_records"
    if records:
        path += f"/{records[0]['id']}"
    verb = "Update" if records else "Create"
    return [
        Change(
            f"{verb} proxied CNAME {host} -> {target}",
            "PATCH" if records else "POST",
            path,
            {"type": "CNAME", "name": host, "content": target, "proxied": True, "ttl": 1},
        )
    ]


def _tunnel(raw: JSONObject, host: str, args: argparse.Namespace) -> JSONObject:
    result, matched, _ = check._check_tunnel_ingress(raw, host, args.port)
    remote: list[JSONObject] = [t for t in raw["tunnels"] if t.get("configuration") is not None]
    if matched is None and any(check._deciding_rule(check._ingress_rules(t), host)[0] for t in remote):
        raise CloudflareError(result.detail)
    options = [
        t
        for t in remote
        if (matched is None or t is matched) and (args.tunnel is None or args.tunnel in (t["id"], t.get("name")))
    ]
    if len(options) != 1:
        raise CloudflareError("Select one matching remotely managed tunnel with --tunnel")
    return options[0]


def _ingress(
    tunnel: JSONObject, base: str, host: str, args: argparse.Namespace, raw: JSONObject, report: check.CheckReport
) -> list[Change]:
    failed = {r.name for r in report.results if r.status == check.FAILED}
    if not failed.intersection({check.TUNNEL_INGRESS, check.TUNNEL_ACCESS}):
        return []
    config = deepcopy(tunnel["configuration"].get("config") or {})
    rules = config.setdefault("ingress", [])
    if not rules:
        rules.append({"service": "http_status:404"})
    _, matched = check._deciding_rule(rules, host)
    rule: JSONObject = matched if isinstance(matched, dict) else {}
    if dump.norm_host(rule.get("hostname", "")) != host:
        # Specialize a wildcard without changing any other hostname.
        pos = next((i for i, r in enumerate(rules) if r is rule), len(rules) - 1)
        rule = deepcopy(rule) if rule.get("hostname") else {"originRequest": deepcopy(rule.get("originRequest") or {})}
        rule["hostname"] = host
        rules.insert(pos, rule)
    if check.TUNNEL_INGRESS in failed:
        origin = args.origin or urlsplit(rule.get("service", "")).hostname or "localhost"
        if not re.fullmatch(r"[a-zA-Z0-9.-]+", origin):
            raise CloudflareError("Supply a valid origin hostname with --origin")
        rule["service"] = f"http://{origin}:{args.port}"
    detail = f"Configure tunnel {tunnel['id']} for {host} -> {rule['service']}"
    pending = None
    if check.TUNNEL_ACCESS in failed:
        team = dump.host((raw.get("organization") or {}).get("auth_domain") or "").removesuffix(check.CF_ACCESS_SUFFIX)
        if not team or (not report.aud and check.ACCESS_APP not in failed):
            raise CloudflareError("Cannot repair tunnel Access without team and AUD")
        rule["originRequest"]["access"] = {"required": True, "teamName": team, "audTag": [report.aud]}
        if not report.aud:
            pending = rule["originRequest"]["access"]
        detail += f" with Access verification for {team} and the application AUD"
    return [Change(detail, "PUT", f"{base}/cfd_tunnel/{tunnel['id']}/configurations", {"config": config}, pending)]


def _execute(client: Client, changes: list[Change], tunnel: JSONObject) -> None:
    app: JSONObject = {}
    for change in changes:
        path = change.path
        if "{app_id}" in path:
            if not app.get("id"):
                raise CloudflareError("Missing new Access application id")
            path = path.format(app_id=app["id"])
        if path.endswith("/configurations"):
            current = client.get(path)
            if not current or current.get("config") != tunnel["configuration"].get("config"):
                raise CloudflareError("Tunnel configuration changed while planning. Run apply again.")
        if change.pending_access is not None:
            if not app.get("aud"):
                raise CloudflareError("Missing new Access application AUD")
            change.pending_access["audTag"] = [app["aud"]]
        result = client.write(change.method, path, change.payload)
        if path.endswith("/apps"):
            app = result


def run(client: Client, args: argparse.Namespace) -> int:
    host = dump.norm_host(args.hostname)
    emails = {email.strip().lower() for email in args.emails}
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) or any(
        not re.fullmatch(r"[^@\s*,]+@[^@\s*,]+", e) for e in emails
    ):
        raise CloudflareError("Supply a concrete hostname and individual email addresses")
    raw = dump.fetch(client, args.account)
    report = check.check_config(dump.normalize(raw), hostname=host, emails=args.emails, port=args.port)
    if report.ok:
        print("No changes needed.")
        print(check.format_report(report), end="")
        return 0
    base = f"/accounts/{raw['account']['id']}"
    changes = _access(raw, base, host, emails)
    tunnel = _tunnel(raw, host, args)
    changes += _ingress(tunnel, base, host, args, raw, report)
    changes += _dns(raw, host, tunnel)
    if not changes:
        raise CloudflareError(check.format_report(report))
    print(f"Plan for {host} in {raw['account']['id']}:")
    for change in changes:
        print(f"  {change.description}")
    if args.dry_run:
        return 0
    if not args.yes:
        try:
            answer = input("Apply these changes? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("Cancelled.")
            return 1
    _execute(client, changes, tunnel)
    fresh = dump.fetch(client, raw["account"]["id"])
    report = check.check_config(dump.normalize(fresh), hostname=host, emails=args.emails, port=args.port)
    print(check.format_report(report), end="")
    return 0 if report.ok else 1
