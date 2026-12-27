"""Plans the writes that make ``netrecon-cf check`` pass, then applies them: Access, then the tunnels, DNS last.

One plan covers every app. They're planned in turn against a copy of the
configuration that includes the earlier ones' ingress rules, as a tunnel's rules
are written all at once.
"""

import argparse
from collections.abc import Collection, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from netrecon.cloudflare import check, dump
from netrecon.cloudflare.api import Client, CloudflareError, JSONObject
from netrecon.cloudflare.published import ORIGIN, App

APP_ID = "{app_id}"


@dataclass
class Change:
    description: str
    method: str
    path: str
    payload: JSONObject
    # The hostname whose new Access application this creates, or whose id its path needs.
    host: str = ""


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


@dataclass
class Plan:
    access: list[Change] = field(default_factory=list)
    tunnels: dict[str, TunnelChange] = field(default_factory=dict)
    dns: list[Change] = field(default_factory=list)

    def descriptions(self) -> list[str]:
        tunnels = [f"update tunnel {t.label}: {route}" for t in self.tunnels.values() for route in t.routes]
        return [c.description for c in self.access] + tunnels + [c.description for c in self.dns]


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


def _access(raw: JSONObject, base: str, target: App) -> list[Change]:
    host, emails = target.hostname, set(target.emails)
    changes, path, policies, app = _plan_app(raw, base + "/access/apps", host, target.name or f"netrecon {host}")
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
        "include": [{"email": {"email": email}} for email in target.emails],
        "exclude": [],
        "require": [],
    }
    verdict = check.check_policies({"policies": [p for p in policies if p is not old] + [policy]}, emails)
    if verdict.status != check.OK:
        raise CloudflareError(verdict.detail)
    allow = f"allow {', '.join(target.emails)}"
    if not old:
        changes.append(Change(f'create Access policy "{policy["name"]}": {allow}', "POST", path, policy, host))
        return changes
    dropped = "; drops its require and exclude rules" if old.get("require") or old.get("exclude") else ""
    removed = check.include_emails(old) - emails
    removes = f"; removes {', '.join(sorted(removed))}" if removed else ""
    description = f'replace Access policy "{policy["name"]}": {allow}{removes}{dropped}'
    changes.append(Change(description, "PUT", f"{path}/{old['id']}", policy))
    return changes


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
    plan: Plan, tunnel: JSONObject, base: str, target: App, raw: JSONObject, report: check.CheckReport
) -> None:
    """Edits the app's rule in the working copy's ``tunnel``, and records the change in ``plan``."""
    failed = {r.name for r in report.results if r.status == check.FAILED}
    if not failed & {check.TUNNEL_INGRESS, check.TUNNEL_ACCESS}:
        return
    host, configuration = target.hostname, tunnel["configuration"]
    if tunnel["id"] not in plan.tunnels:
        path = f"{base}/cfd_tunnel/{tunnel['id']}/configurations"
        old = deepcopy(configuration.get("config"))
        plan.tunnels[tunnel["id"]] = TunnelChange(path, check.label(tunnel), old, configuration)
    change = plan.tunnels[tunnel["id"]]
    config = configuration["config"] = configuration.get("config") or {}
    config["ingress"] = config.get("ingress") or []
    rule = _route_rule(config["ingress"], host)
    if check.TUNNEL_INGRESS in failed:
        _set_service(rule, target)
    route = f"{host} -> {rule.get('service')}"
    if check.TUNNEL_ACCESS in failed:
        access = _set_access(rule, raw, report, check.ACCESS_APP in failed)
        if not report.aud:
            change.pending[host] = access
        route += f", Access check for team {access['teamName']}"
    change.routes.append(route)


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


def _created(created: Mapping[str, JSONObject], host: str, key: str) -> str:
    """The id or AUD of the Access application just created for ``host``."""
    value = created.get(host, {}).get(key)
    if not value:
        raise CloudflareError(f"new Access application has no {'AUD' if key == 'aud' else key}")
    return str(value)


def _update_tunnel(client: Client, change: TunnelChange, created: Mapping[str, JSONObject]) -> None:
    for host, access in change.pending.items():
        access["audTag"] = [_created(created, host, "aud")]
    current = client.get(change.path)
    if not current or current.get("config") != change.old:
        raise CloudflareError("tunnel configuration changed; run apply again")
    client.write("PUT", change.path, {"config": change.configuration["config"]})


def _execute(client: Client, plan: Plan) -> None:
    created: dict[str, JSONObject] = {}
    for change in plan.access:
        path = change.path
        if APP_ID in path:
            path = path.replace(APP_ID, _created(created, change.host, "id"))
        result = client.write(change.method, path, change.payload)
        if path.endswith("/apps"):
            created[change.host] = result
    for tunnel in plan.tunnels.values():
        _update_tunnel(client, tunnel, created)
    for change in plan.dns:
        client.write(change.method, change.path, change.payload)


def _plan_target(
    plan: Plan, raw: JSONObject, target: App, wanted_tunnel: str | None, own_hosts: Collection[str]
) -> None:
    report = check.check_target(raw, target)
    if report.ok:
        return
    base = f"/accounts/{raw['account']['id']}"
    before = len(plan.descriptions())
    plan.access += _access(raw, base, target)
    tunnel = _tunnel(raw, target, wanted_tunnel, own_hosts)
    _ingress(plan, tunnel, base, target, raw, report)
    plan.dns += _dns(raw, target.hostname, tunnel)
    if len(plan.descriptions()) == before:
        raise CloudflareError("no fix for:\n" + check.format_report(report).rstrip("\n"))


def make_plan(raw: JSONObject, targets: Sequence[App], wanted_tunnel: str | None) -> Plan:
    """The changes for every app that fails its check; any that can't be planned stops them all."""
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
    return plan


def _describe(target: App) -> str:
    where = f"{target.origin}:{target.port}" if target.origin else f"port {target.port}"
    name = f" ({target.name})" if target.name else ""
    return f"{target.hostname}{name}: {where}, allow {', '.join(target.emails)}"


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


def run(client: Client, args: argparse.Namespace, targets: Sequence[App]) -> int:
    """Plans and, once confirmed, applies the changes ``targets`` need: netrecon, then other apps."""
    raw = dump.fetch(client, args.account)
    plan = make_plan(raw, targets, args.tunnel)
    if not plan.descriptions():
        print("nothing to do")
        return check.print_reports(raw, targets)
    account = raw["account"]["id"]
    _print_plan(plan, targets, account)
    if args.dry_run:
        return 0
    if not (args.yes or _confirmed()):
        print("cancelled")
        return 1
    _execute(client, plan)
    return check.print_reports(dump.fetch(client, account), targets)
