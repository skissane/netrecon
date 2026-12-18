"""Validates a normalized Cloudflare dump against what netrecon needs (#194).

Pure functions over ``dump.normalize``'s output with no Django or I/O
dependencies, so both ``netrecon-cf check`` and the Health page drift check
(#196) can use them.
"""

import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from netrecon.cloudflare import dump
from netrecon.cloudflare.api import JSONObject

OK: Literal["ok"] = "ok"
FAILED: Literal["failed"] = "failed"
type Status = Literal["ok", "failed"]

DEFAULT_WEB_PORT = 8000
SKIPPED_APP_TYPES = frozenset({"app_launcher", "bookmark"})
CF_ACCESS_SUFFIX = ".cloudflareaccess.com"
WHOLE_HOST_PATHS = frozenset({"", "/", "/*"})


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str


@dataclass(frozen=True)
class CheckReport:
    results: tuple[CheckResult, ...]
    team_domain: str | None
    aud: str | None

    @property
    def ok(self) -> bool:
        return all(result.status == OK for result in self.results)


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _norm_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _normalize_team_domain(org: Mapping[str, Any]) -> str | None:
    raw = _str(org.get("auth_domain")).strip()
    if not raw:
        return None
    if "://" in raw:
        parts = urllib.parse.urlsplit(raw)
        host = _norm_host(parts.hostname or parts.netloc)
    else:
        host = _norm_host(raw.rstrip("/"))
    return f"https://{host}" if host else None


def _team_host(team_domain: str) -> str:
    try:
        parts = urllib.parse.urlsplit(team_domain if "://" in team_domain else f"//{team_domain}")
        host = parts.hostname or parts.netloc
    except ValueError:
        host = team_domain
    return _norm_host(host)


def _team_slug(team_domain: str) -> str:
    host = _team_host(team_domain)
    return host.removesuffix(CF_ACCESS_SUFFIX)


def _label(obj: Mapping[str, Any]) -> str:
    name = _str(obj.get("name")).strip()
    obj_id = _str(obj.get("id")).strip()
    if name and obj_id:
        return f"{name} ({obj_id})"
    return name or obj_id or "<unnamed>"


def _app_domain_entries(app: Mapping[str, Any]) -> list[str]:
    entries: list[str] = []
    domain = _str(app.get("domain")).strip()
    if domain:
        entries.append(domain)
    self_hosted = app.get("self_hosted_domains")
    if isinstance(self_hosted, list):
        entries.extend(item.strip() for item in self_hosted if isinstance(item, str) and item.strip())
    destinations = app.get("destinations")
    if isinstance(destinations, list):
        for dest in destinations:
            if isinstance(dest, Mapping):
                uri = _str(dest.get("uri")).strip()
                if uri:
                    entries.append(uri)
    return entries


def _match_entry(entry: str, hostname: str) -> Literal["exact", "wildcard"] | None:
    try:
        parts = urllib.parse.urlsplit(entry if "://" in entry else f"//{entry}")
    except ValueError:
        return None
    if parts.path not in WHOLE_HOST_PATHS:
        return None
    entry_host = _norm_host(parts.hostname or "")
    if not entry_host:
        return None
    if entry_host == hostname:
        return "exact"
    if entry_host.startswith("*."):
        suffix = entry_host[2:]
        if suffix and hostname.endswith(f".{suffix}"):
            prefix = hostname[: -len(suffix) - 1]
            if prefix and "." not in prefix:
                return "wildcard"
    return None


def _check_access_app(config: Mapping[str, Any], hostname: str) -> tuple[CheckResult, Mapping[str, Any] | None]:
    exact: list[Mapping[str, Any]] = []
    wildcard: list[Mapping[str, Any]] = []
    raw_apps = config.get("access_apps")
    apps = raw_apps if isinstance(raw_apps, list) else []
    for app in apps:
        if not isinstance(app, Mapping):
            continue
        if _str(app.get("type")).strip().lower() in SKIPPED_APP_TYPES:
            continue
        best: Literal["exact", "wildcard"] | None = None
        for entry in _app_domain_entries(app):
            kind = _match_entry(entry, hostname)
            if kind == "exact":
                best = "exact"
                break
            if kind == "wildcard":
                best = "wildcard"
        if best == "exact":
            exact.append(app)
        elif best == "wildcard":
            wildcard.append(app)

    matches = exact or wildcard
    if not matches:
        return CheckResult("Access app", FAILED, f"no Access application covers {hostname}"), None
    if len(matches) > 1:
        labels = ", ".join(_label(app) for app in matches)
        return CheckResult("Access app", FAILED, f"multiple Access applications cover {hostname}: {labels}"), None
    matched = matches[0]
    return CheckResult("Access app", OK, f"{_label(matched)} covers {hostname}"), matched


def _extract_email_rule(rule: Mapping[str, Any]) -> str | None:
    if list(rule.keys()) != ["email"]:
        return None
    inner = rule.get("email")
    if not isinstance(inner, Mapping):
        return None
    addr = _str(inner.get("email")).strip().lower()
    return addr or None


def _rule_set_emails(rules: object) -> tuple[bool, set[str]]:
    """Returns ``(has_everyone, emails)`` for a policy's ``include`` or ``exclude`` list."""
    if not isinstance(rules, list):
        return False, set()
    has_everyone = False
    found: set[str] = set()
    for rule in rules:
        if not isinstance(rule, Mapping):
            continue
        if "everyone" in rule:
            has_everyone = True
        addr = _extract_email_rule(rule)
        if addr is not None:
            found.add(addr)
    return has_everyone, found


def _policy_sort_key(policy: Mapping[str, Any]) -> tuple[int, str, str]:
    prec = policy.get("precedence")
    precedence = prec if isinstance(prec, int) and not isinstance(prec, bool) else 0
    return (precedence, _str(policy.get("name")), _str(policy.get("id")))


def _check_policies(app: Mapping[str, Any] | None, expected_emails: set[str]) -> CheckResult:
    name = "Access policies"
    if app is None:
        return CheckResult(name, FAILED, "no Access application matched")
    raw_policies = app.get("policies")
    policies = sorted(
        (p for p in (raw_policies if isinstance(raw_policies, list) else []) if isinstance(p, Mapping)),
        key=_policy_sort_key,
    )
    if not policies:
        return CheckResult(name, FAILED, "no policies configured")

    violations: list[str] = []
    allowed_emails: set[str] = set()
    earlier_denies: list[tuple[bool, set[str], bool, set[str]]] = []

    for policy in policies:
        pol_name = _str(policy.get("name")).strip() or _str(policy.get("id")).strip() or "<unnamed>"
        decision = _str(policy.get("decision")).strip().lower()
        if decision == "bypass":
            violations.append(f'bypass policy "{pol_name}"')
            continue
        if decision == "deny":
            inc_all, inc_emails = _rule_set_emails(policy.get("include"))
            exc_all, exc_emails = _rule_set_emails(policy.get("exclude"))
            earlier_denies.append((inc_all, inc_emails, exc_all, exc_emails))
            continue
        if decision != "allow":
            violations.append(f'unsupported policy decision "{decision or "missing"}" in "{pol_name}"')
            continue

        include = policy.get("include")
        if not isinstance(include, list) or not include:
            violations.append(f'allow policy "{pol_name}" has no include rules')
            continue

        policy_emails: set[str] = set()
        for rule in include:
            if not isinstance(rule, Mapping) or not rule:
                violations.append(f'allow policy "{pol_name}" has invalid include rule')
                continue
            if "everyone" in rule:
                violations.append(f'allow policy "{pol_name}" includes everyone')
                continue
            addr = _extract_email_rule(rule)
            if addr is not None:
                policy_emails.add(addr)
            else:
                keys = ", ".join(sorted(str(k) for k in rule))
                violations.append(f'allow policy "{pol_name}" has non-email rule: {keys}')

        exc_all, exc_emails = _rule_set_emails(policy.get("exclude"))
        if exc_all:
            policy_emails.clear()
        elif exc_emails:
            policy_emails -= exc_emails

        blocked = {
            addr
            for addr in policy_emails
            if any(
                (inc_all or addr in inc_emails) and not (d_exc_all or addr in d_exc_emails)
                for inc_all, inc_emails, d_exc_all, d_exc_emails in earlier_denies
            )
        }
        if blocked:
            violations.append(f'earlier deny blocks {", ".join(sorted(blocked))} before allow policy "{pol_name}"')
            policy_emails -= blocked

        allowed_emails |= policy_emails

    unexpected = sorted(allowed_emails - expected_emails)
    missing = sorted(expected_emails - allowed_emails)
    if unexpected:
        violations.append(f"unexpected allowed emails: {', '.join(unexpected)}")
    if missing:
        violations.append(f"missing allowed emails: {', '.join(missing)}")

    if violations:
        return CheckResult(name, FAILED, "; ".join(violations))
    return CheckResult(name, OK, f"allows only {', '.join(sorted(allowed_emails))}")


def _check_tunnel_ingress(
    config: Mapping[str, Any], hostname: str, port: int
) -> tuple[CheckResult, Mapping[str, Any] | None, Mapping[str, Any] | None]:
    name = "Tunnel ingress"
    raw_tunnels = config.get("tunnels")
    tunnels = raw_tunnels if isinstance(raw_tunnels, list) else []
    matches: list[tuple[Mapping[str, Any], Mapping[str, Any]]] = []

    for tunnel in tunnels:
        if not isinstance(tunnel, Mapping):
            continue
        configuration = tunnel.get("configuration")
        if not isinstance(configuration, Mapping):
            continue
        cfg = configuration.get("config")
        if not isinstance(cfg, Mapping):
            continue
        ingress = cfg.get("ingress")
        if not isinstance(ingress, list):
            continue
        for rule in ingress:
            if not isinstance(rule, Mapping):
                continue
            if _norm_host(_str(rule.get("hostname"))) == hostname:
                matches.append((tunnel, rule))

    if not matches:
        return CheckResult(name, FAILED, f"no tunnel ingress rule for {hostname}"), None, None
    if len(matches) > 1:
        return CheckResult(name, FAILED, f"multiple tunnel ingress rules for {hostname}"), None, None

    tunnel, rule = matches[0]
    path = _str(rule.get("path")).strip()
    if path:
        return (
            CheckResult(name, FAILED, f"tunnel {_label(tunnel)} ingress rule for {hostname} is path-scoped ({path})"),
            tunnel,
            rule,
        )

    service = _str(rule.get("service")).strip()
    try:
        parsed = urllib.parse.urlsplit(service)
        parsed_port = parsed.port
    except ValueError:
        parsed = None
        parsed_port = None

    if parsed is None or parsed.scheme.lower() != "http" or not parsed.hostname or parsed_port != port:
        return (
            CheckResult(
                name,
                FAILED,
                f"tunnel {_label(tunnel)} routes {hostname} to {service or '<missing>'}, expected port {port}",
            ),
            tunnel,
            rule,
        )
    return CheckResult(name, OK, f"{_label(tunnel)} -> {service}"), tunnel, rule


def _check_tunnel_access(
    rule: Mapping[str, Any] | None,
    app_aud: str | None,
    team_domain: str | None,
) -> CheckResult:
    name = "Tunnel Access"
    if rule is None:
        return CheckResult(name, FAILED, "no tunnel ingress rule matched")
    origin_request = rule.get("originRequest")
    access = origin_request.get("access") if isinstance(origin_request, Mapping) else None
    if not isinstance(access, Mapping) or not access:
        return CheckResult(name, OK, "not enabled on ingress rule")

    required = access.get("required")
    aud_tag = access.get("audTag")
    team_name = _str(access.get("teamName")).strip()
    if not required and not aud_tag and not team_name:
        return CheckResult(name, OK, "not enabled on ingress rule")

    problems: list[str] = []
    if not required:
        problems.append("originRequest.access.required is false")

    if not isinstance(aud_tag, list) or not aud_tag or not all(isinstance(a, str) for a in aud_tag):
        problems.append("originRequest.access.audTag is missing or invalid")
    elif app_aud is None:
        problems.append("cannot verify originRequest.access.audTag without a matched Access application")
    elif aud_tag != [app_aud]:
        problems.append(f"stale originRequest.access.audTag {aud_tag!r} != [{app_aud!r}]")

    if not team_name:
        problems.append("originRequest.access.teamName is missing")
    elif team_domain is None:
        problems.append("cannot verify originRequest.access.teamName without organization auth_domain")
    else:
        norm_team = _team_host(team_name)
        expected_host = _team_host(team_domain)
        expected_slug = _team_slug(team_domain)
        if norm_team not in (expected_host, expected_slug):
            problems.append(f"originRequest.access.teamName {team_name!r} does not match {expected_host}")

    if problems:
        return CheckResult(name, FAILED, "; ".join(problems))
    return CheckResult(name, OK, f"audTag and teamName ({team_name}) match Access application")


def _check_dns(config: Mapping[str, Any], hostname: str, tunnel: Mapping[str, Any] | None) -> CheckResult:
    name = "DNS"
    tunnel_id = _str(tunnel.get("id")).strip() if tunnel is not None else ""
    if not tunnel_id:
        return CheckResult(name, FAILED, "cannot verify DNS target without a matching tunnel")

    raw_records = config.get("dns_records")
    records = [
        r
        for r in (raw_records if isinstance(raw_records, list) else [])
        if isinstance(r, Mapping) and _norm_host(_str(r.get("name"))) == hostname
    ]
    if not records:
        return CheckResult(name, FAILED, f"no DNS record for {hostname}")
    if len(records) > 1:
        summary = ", ".join(f"{_str(r.get('type'))} -> {_str(r.get('content'))}" for r in records)
        return CheckResult(name, FAILED, f"multiple DNS records for {hostname}: {summary}")

    record = records[0]
    rtype = _str(record.get("type")).strip().upper()
    content = _norm_host(_str(record.get("content")))
    expected_target = f"{tunnel_id}{dump.TUNNEL_SUFFIX}".lower()

    problems: list[str] = []
    if rtype != "CNAME":
        problems.append(f"expected CNAME, found {rtype or 'unknown'} -> {content}")
    elif content != expected_target:
        problems.append(f"CNAME points to {content}, expected {expected_target}")
    if record.get("proxied") is not True:
        problems.append("record is not proxied")

    if problems:
        return CheckResult(name, FAILED, "; ".join(problems))
    return CheckResult(name, OK, f"{hostname} CNAME -> {expected_target} (proxied)")


def check_config(
    config: JSONObject | Mapping[str, Any],
    *,
    hostname: str,
    emails: Sequence[str],
    port: int = DEFAULT_WEB_PORT,
) -> CheckReport:
    """Validate a normalized Cloudflare configuration dump against netrecon's expectations."""
    norm_hostname = _norm_host(hostname)
    expected_emails = {e.strip().lower() for e in emails if e.strip()}

    raw_org = config.get("organization")
    org_team_domain = _normalize_team_domain(raw_org) if isinstance(raw_org, Mapping) else None

    app_result, matched_app = _check_access_app(config, norm_hostname)
    matched_aud = _str(matched_app.get("aud")).strip() or None if matched_app is not None else None
    report_team_domain = org_team_domain if matched_app is not None else None

    policies_result = _check_policies(matched_app, expected_emails)
    ingress_result, matched_tunnel, matched_rule = _check_tunnel_ingress(config, norm_hostname, port)
    tunnel_access_result = _check_tunnel_access(matched_rule, matched_aud, org_team_domain)
    dns_result = _check_dns(config, norm_hostname, matched_tunnel)

    return CheckReport(
        results=(app_result, policies_result, ingress_result, tunnel_access_result, dns_result),
        team_domain=report_team_domain,
        aud=matched_aud,
    )


def format_report(report: CheckReport) -> str:
    """Format a ``CheckReport`` in terse ``install.py --check`` style."""
    lines = [f"{result.status.upper():8} {result.name}: {result.detail}" for result in report.results]
    if report.team_domain and report.aud:
        lines.append(f"install.py --cf-access-team={report.team_domain} --cf-access-aud={report.aud}")
    elif report.aud:
        lines.append(f"install.py --cf-access-aud={report.aud} (team domain missing)")
    elif report.team_domain:
        lines.append(f"install.py --cf-access-team={report.team_domain} (AUD missing)")

    failed = sum(1 for result in report.results if result.status != OK)
    if failed:
        lines.append(f"{failed} of {len(report.results)} checks failed")
    else:
        lines.append(f"All {len(report.results)} checks passed")
    return "\n".join(lines) + "\n"
