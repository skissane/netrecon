"""Validates a normalized Cloudflare dump against what netrecon needs (#194).

Pure functions over ``dump.normalize``'s output with no Django or I/O
dependencies, so both ``netrecon-cf check`` and the Health page drift check
(#196) can use them.
"""

import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from netrecon.cloudflare import deploy, dump, rest_api, service_tokens, token_paths
from netrecon.cloudflare.api import JSONObject
from netrecon.cloudflare.published import App, TokenPath

OK: Literal["ok"] = "ok"
FAILED: Literal["failed"] = "failed"
type Status = Literal["ok", "failed"]

DEFAULT_WEB_PORT = 8000
SKIPPED_APP_TYPES = frozenset({"app_launcher", "bookmark"})
CF_ACCESS_SUFFIX = ".cloudflareaccess.com"
WHOLE_HOST_PATHS = frozenset({"", "/", "/*"})
DEFAULT_PORTS = {"http": 80}

ACCESS_APP = "Access app"
ACCESS_AUD = "Access AUD"
ACCESS_POLICIES = "Access policies"
TUNNEL_INGRESS = "Tunnel ingress"
TUNNEL_ACCESS = "Tunnel Access"
DNS = "DNS"
DEPLOY = "Deploy app"
REST_API = "REST API app"
SERVICE_TOKENS = "Service tokens"
TOKEN_PATHS = "Service token paths"

# A rule's verdict for one email: True or False, or None when the rule isn't
# an email or everyone rule, so the check can't tell.
type Verdict = bool | None
type Match = Literal["exact", "wildcard"]
MATCH_ORDER: tuple[Match, ...] = ("exact", "wildcard")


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
    # install.py's flags for the deploy application, if there's one.
    deploy_flags: str | None = None
    # And for the REST API application, if there's one.
    rest_api_flags: str | None = None
    # The AUDs of the app's service token paths' applications, by path, for those that exist.
    path_auds: tuple[tuple[str, str], ...] = ()

    @property
    def ok(self) -> bool:
        return all(result.status == OK for result in self.results)


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _team_host(team_domain: str) -> str:
    return dump.host(team_domain.strip().rstrip("/"))


def _normalize_team_domain(org: Mapping[str, Any]) -> str | None:
    host = _team_host(_str(org.get("auth_domain")))
    return f"https://{host}" if host else None


def label(obj: Mapping[str, Any]) -> str:
    name = _str(obj.get("name")).strip()
    obj_id = _str(obj.get("id")).strip()
    if name and obj_id:
        return f"{name} ({obj_id})"
    return name or obj_id or "<unnamed>"


def _match_host(pattern: str, hostname: str, *, multi_label: bool) -> Match | None:
    """How ``pattern`` (a hostname, or ``*.`` and a suffix) matches ``hostname``."""
    if not pattern:
        return None
    if pattern == hostname:
        return "exact"
    if pattern.startswith("*.") and hostname.endswith(pattern[1:]):
        prefix = hostname[: -len(pattern) + 1]
        if prefix and (multi_label or "." not in prefix):
            return "wildcard"
    return None


def match_entry(entry: str, hostname: str) -> Match | None:
    try:
        path = urllib.parse.urlsplit(entry if "://" in entry else f"//{entry}").path
    except ValueError:
        return None
    if path not in WHOLE_HOST_PATHS:
        return None
    return _match_host(dump.host(entry), hostname, multi_label=False)


def _best_match(matches: Iterable[Match | None]) -> Match | None:
    found = set(matches)
    for kind in MATCH_ORDER:
        if kind in found:
            return kind
    return None


def check_access_app(config: Mapping[str, Any], hostname: str) -> tuple[CheckResult, Mapping[str, Any] | None]:
    found: dict[Match, list[Mapping[str, Any]]] = {"exact": [], "wildcard": []}
    for app in _list(config.get("access_apps")):
        if not isinstance(app, Mapping) or _str(app.get("type")).strip().lower() in SKIPPED_APP_TYPES:
            continue
        best = _best_match(match_entry(entry, hostname) for entry in dump.app_domains(app))
        if best is not None:
            found[best].append(app)

    matches = found["exact"] or found["wildcard"]
    if not matches:
        return CheckResult(ACCESS_APP, FAILED, f"no Access application covers {hostname}"), None
    if len(matches) > 1:
        labels = ", ".join(label(app) for app in matches)
        return CheckResult(ACCESS_APP, FAILED, f"multiple Access applications cover {hostname}: {labels}"), None
    return CheckResult(ACCESS_APP, OK, f"{label(matches[0])} covers {hostname}"), matches[0]


def _rule_email(rule: Mapping[str, Any]) -> str | None:
    if list(rule.keys()) != ["email"]:
        return None
    inner = rule.get("email")
    addr = _str(inner.get("email")).strip().lower() if isinstance(inner, Mapping) else ""
    return addr or None


def _rule_verdict(rule: object, email: str) -> Verdict:
    if not isinstance(rule, Mapping):
        return None
    if list(rule.keys()) == ["everyone"]:
        return True
    addr = _rule_email(rule)
    return None if addr is None else addr == email


def _first_of(found: set[Verdict], order: tuple[Verdict, Verdict], *, default: bool) -> Verdict:
    for verdict in order:
        if verdict in found:
            return verdict
    return default


def _any(verdicts: Iterable[Verdict]) -> Verdict:
    return _first_of(set(verdicts), (True, None), default=False)


def _all(verdicts: Iterable[Verdict]) -> Verdict:
    return _first_of(set(verdicts), (False, None), default=True)


def _policy_verdict(policy: Mapping[str, Any], email: str) -> Verdict:
    """Whether ``policy`` matches ``email``: any include, every require and no exclude rule."""
    include = _any(_rule_verdict(rule, email) for rule in _list(policy.get("include")))
    require = _all(_rule_verdict(rule, email) for rule in _list(policy.get("require")))
    exclude = _any(_rule_verdict(rule, email) for rule in _list(policy.get("exclude")))
    return _all([include, require, None if exclude is None else not exclude])


def _unknown_rules(policy: Mapping[str, Any]) -> str:
    keys: set[str] = set()
    for part in ("include", "require", "exclude"):
        for rule in _list(policy.get(part)):
            if not isinstance(rule, Mapping) or not rule:
                keys.add("<invalid>")
            elif list(rule.keys()) != ["everyone"] and _rule_email(rule) is None:
                keys.update(str(key) for key in rule)
    return ", ".join(sorted(keys))


def policy_name(policy: Mapping[str, Any]) -> str:
    return _str(policy.get("name")).strip() or _str(policy.get("id")).strip() or "<unnamed>"


def _policy_sort_key(policy: Mapping[str, Any]) -> tuple[int, str, str]:
    prec = policy.get("precedence")
    precedence = prec if isinstance(prec, int) and not isinstance(prec, bool) else 0
    return (precedence, _str(policy.get("name")), _str(policy.get("id")))


def _allow_include_problems(policy: Mapping[str, Any]) -> list[str]:
    """Problems with an allow policy's include rules, which must name only email addresses."""
    name = policy_name(policy)
    include = _list(policy.get("include"))
    if not include:
        return [f'allow policy "{name}" has no include rules']
    problems: list[str] = []
    for rule in include:
        if not isinstance(rule, Mapping) or not rule:
            problems.append(f'allow policy "{name}" has invalid include rule')
        elif "everyone" in rule:
            problems.append(f'allow policy "{name}" includes everyone')
        elif _rule_email(rule) is None:
            problems.append(f'allow policy "{name}" has non-email rule: {", ".join(sorted(str(k) for k in rule))}')
    return problems


def include_emails(policy: Mapping[str, Any]) -> set[str]:
    return {addr for rule in _list(policy.get("include")) if isinstance(rule, Mapping) if (addr := _rule_email(rule))}


def _decide(policies: Sequence[Mapping[str, Any]], email: str) -> tuple[Mapping[str, Any] | None, bool]:
    """The first policy that matches ``email`` or can't be evaluated for it, and whether it could be."""
    for policy in policies:
        verdict = _policy_verdict(policy, email)
        if verdict is None:
            return policy, False
        if verdict:
            return policy, True
    return None, True


def _screen_policies(
    policies: Sequence[Mapping[str, Any]],
) -> tuple[list[str], list[Mapping[str, Any]], set[str]]:
    """Problems with the policies themselves, the allow and deny policies, and the emails allow policies list."""
    problems: list[str] = []
    evaluated: list[Mapping[str, Any]] = []
    listed: set[str] = set()
    for policy in policies:
        decision = _str(policy.get("decision")).strip().lower()
        # Service Auth policies apply only to requests with a service token (see check_service_tokens).
        if decision == service_tokens.NON_IDENTITY:
            continue
        if decision == "bypass":
            problems.append(f'bypass policy "{policy_name(policy)}"')
            continue
        if decision not in ("allow", "deny"):
            problems.append(f'unsupported policy decision "{decision or "missing"}" in "{policy_name(policy)}"')
            continue
        if decision == "allow":
            problems += _allow_include_problems(policy)
            listed |= include_emails(policy)
        evaluated.append(policy)
    return problems, evaluated, listed


def check_policies(app: Mapping[str, Any], expected_emails: set[str]) -> CheckResult:
    """Access applies the first allow or deny policy, by precedence, that matches; none denies."""
    policies = sorted((p for p in _list(app.get("policies")) if isinstance(p, Mapping)), key=_policy_sort_key)
    if not policies:
        return CheckResult(ACCESS_POLICIES, FAILED, "no policies configured")

    problems, evaluated, listed = _screen_policies(policies)
    allowed: set[str] = set()
    missing: list[str] = []
    unknown: dict[str, str] = {}
    for email in sorted(expected_emails | listed):
        decider, known = _decide(evaluated, email)
        if decider is not None and not known:
            unknown[policy_name(decider)] = _unknown_rules(decider)
        elif decider is not None and _str(decider.get("decision")).strip().lower() == "allow":
            allowed.add(email)
        elif decider is not None and email in expected_emails & listed:
            problems.append(f'deny policy "{policy_name(decider)}" blocks {email}')
        elif email in expected_emails:
            missing.append(email)
    problems += [f'cannot evaluate "{name}": {keys}' for name, keys in unknown.items()]
    if unexpected := sorted(allowed - expected_emails):
        problems.append(f"unexpected allowed emails: {', '.join(unexpected)}")
    if missing:
        problems.append(f"missing allowed emails: {', '.join(missing)}")

    if problems:
        return CheckResult(ACCESS_POLICIES, FAILED, "; ".join(problems))
    return CheckResult(ACCESS_POLICIES, OK, f"allows only {', '.join(sorted(allowed))}")


def ingress_rules(tunnel: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    configuration = tunnel.get("configuration")
    cfg = configuration.get("config") if isinstance(configuration, Mapping) else None
    ingress = cfg.get("ingress") if isinstance(cfg, Mapping) else None
    return [rule for rule in _list(ingress) if isinstance(rule, Mapping)]


def deciding_rule(rules: Sequence[Mapping[str, Any]], hostname: str) -> tuple[Match | None, Mapping[str, Any] | None]:
    """How the tunnel names ``hostname``, and the rule cloudflared uses for its root path.

    cloudflared takes the first rule whose hostname matches (a rule without one
    matches every hostname) and whose ``path`` is empty; a rule with a path
    serves only some paths.
    """
    named = _best_match(
        _match_host(dump.norm_host(_str(rule.get("hostname"))), hostname, multi_label=True) for rule in rules
    )
    if named is None:
        return None, None
    for rule in rules:
        rule_host = dump.norm_host(_str(rule.get("hostname")))
        if _str(rule.get("path")).strip():
            continue
        if not rule_host or _match_host(rule_host, hostname, multi_label=True):
            return named, rule
    return named, None


def _service_address(service: str) -> tuple[str, int] | None:
    """The host and port of an ``http://host[:port]`` service, or None for any other service."""
    try:
        parsed = urllib.parse.urlsplit(service)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme != "http" or not parsed.hostname:
        return None
    return parsed.hostname, port or DEFAULT_PORTS[scheme]


def check_tunnel_ingress(
    config: Mapping[str, Any], hostname: str, port: int, origin: str = ""
) -> tuple[CheckResult, Mapping[str, Any] | None, Mapping[str, Any] | None]:
    found: dict[Match, list[tuple[Mapping[str, Any], Mapping[str, Any] | None]]] = {"exact": [], "wildcard": []}
    for tunnel in _list(config.get("tunnels")):
        if not isinstance(tunnel, Mapping):
            continue
        named, rule = deciding_rule(ingress_rules(tunnel), hostname)
        if named is not None:
            found[named].append((tunnel, rule))

    matches = found["exact"] or found["wildcard"]
    if not matches:
        return CheckResult(TUNNEL_INGRESS, FAILED, f"no tunnel ingress rule for {hostname}"), None, None
    if len(matches) > 1:
        labels = ", ".join(label(tunnel) for tunnel, _ in matches)
        return CheckResult(TUNNEL_INGRESS, FAILED, f"multiple tunnels route {hostname}: {labels}"), None, None

    tunnel, rule = matches[0]
    if rule is None:
        detail = f"tunnel {label(tunnel)} routes only some paths of {hostname}"
        return CheckResult(TUNNEL_INGRESS, FAILED, detail), tunnel, None
    service = _str(rule.get("service")).strip()
    host, found_port = _service_address(service) or ("", None)
    if found_port != port or (origin and host != origin):
        expected = f"{origin}:{port}" if origin else f"port {port}"
        detail = f"tunnel {label(tunnel)} routes {hostname} to {service or '<missing>'}, expected {expected}"
        return CheckResult(TUNNEL_INGRESS, FAILED, detail), tunnel, rule
    return CheckResult(TUNNEL_INGRESS, OK, f"{label(tunnel)} -> {service}"), tunnel, rule


def _check_tunnel_access(
    rule: Mapping[str, Any],
    app_aud: str | None,
    team_domain: str | None,
    others: Sequence[str] = (),
    *,
    required_on: bool = False,
) -> CheckResult:
    """cloudflared's own check of the Access JWT, which ``required_on`` requires, as for published apps."""
    origin_request = rule.get("originRequest")
    access = origin_request.get("access") if isinstance(origin_request, Mapping) else None
    required = access.get("required") if isinstance(access, Mapping) else None
    aud_tag = access.get("audTag") if isinstance(access, Mapping) else None
    team_name = _str(access.get("teamName")).strip() if isinstance(access, Mapping) else ""
    if not isinstance(access, Mapping) or (not required and not aud_tag and not team_name):
        return CheckResult(TUNNEL_ACCESS, FAILED if required_on else OK, "not enabled on ingress rule")

    problems: list[str] = []
    if not required:
        problems.append("originRequest.access.required is false")

    if not isinstance(aud_tag, list) or not aud_tag or not all(isinstance(a, str) for a in aud_tag):
        problems.append("originRequest.access.audTag is missing or invalid")
    elif app_aud is None:
        problems.append("cannot verify originRequest.access.audTag without a matched Access application")
    elif not deploy.same_audiences(aud_tag, expected := deploy.audiences(app_aud, *others)):
        problems.append(f"stale originRequest.access.audTag {aud_tag!r} != {expected!r}")

    if team_problem := team_name_problem(rule, team_domain):
        problems.append(team_problem)

    if problems:
        return CheckResult(TUNNEL_ACCESS, FAILED, "; ".join(problems))
    return CheckResult(TUNNEL_ACCESS, OK, f"audTag and teamName ({team_name}) match Access application")


def team_name_problem(rule: Mapping[str, Any], team_domain: str | None) -> str | None:
    """A problem with the ingress rule's ``originRequest.access.teamName``, which must name the Access team."""
    origin_request = rule.get("originRequest")
    access = origin_request.get("access") if isinstance(origin_request, Mapping) else None
    team_name = _str(access.get("teamName")).strip() if isinstance(access, Mapping) else ""
    if not team_name:
        return "originRequest.access.teamName is missing"
    if team_domain is None:
        return "cannot verify originRequest.access.teamName without organization auth_domain"
    expected_host = _team_host(team_domain)
    if _team_host(team_name) not in (expected_host, expected_host.removesuffix(CF_ACCESS_SUFFIX)):
        return f"originRequest.access.teamName {team_name!r} does not match {expected_host}"
    return None


def team_domain(config: Mapping[str, Any]) -> str | None:
    """The Access team domain, from the organization's ``auth_domain``."""
    org = config.get("organization")
    return _normalize_team_domain(org) if isinstance(org, Mapping) else None


def route_drift(config: Mapping[str, Any], hostname: str, port: int, origin: str = "") -> list[str]:
    """Problems with the hostname's DNS record and the tunnel's Access team name.

    ``config`` needs ``dns_records`` and ``organization`` as well as the tunnels.
    A route that ``access_drift`` finds missing, or without cloudflared's Access check, has no problems here.
    """
    hostname = dump.norm_host(hostname)
    _, tunnel, rule = check_tunnel_ingress(config, hostname, port, origin)
    problems = []
    if rule is not None and access_enabled(rule) and (problem := team_name_problem(rule, team_domain(config))):
        problems.append(problem)
    if tunnel is not None and _str(tunnel.get("id")).strip():
        dns = check_dns(config, hostname, tunnel)
        if dns.status == FAILED:
            problems.append(dns.detail)
    return problems


def check_dns(config: Mapping[str, Any], hostname: str, tunnel: Mapping[str, Any]) -> CheckResult:
    records = [
        r
        for r in _list(config.get("dns_records"))
        if isinstance(r, Mapping) and dump.norm_host(_str(r.get("name"))) == hostname
    ]
    if not records:
        return CheckResult(DNS, FAILED, f"no DNS record for {hostname}")
    if len(records) > 1:
        summary = ", ".join(f"{_str(r.get('type'))} -> {_str(r.get('content'))}" for r in records)
        return CheckResult(DNS, FAILED, f"multiple DNS records for {hostname}: {summary}")

    record = records[0]
    rtype = _str(record.get("type")).strip().upper()
    content = dump.norm_host(_str(record.get("content")))
    expected_target = f"{_str(tunnel.get('id')).strip()}{dump.TUNNEL_SUFFIX}".lower()

    problems: list[str] = []
    if rtype != "CNAME":
        problems.append(f"expected CNAME, found {rtype or 'unknown'} -> {content}")
    elif content != expected_target:
        problems.append(f"CNAME points to {content}, expected {expected_target}")
    if record.get("proxied") is not True:
        problems.append("record is not proxied")

    if problems:
        return CheckResult(DNS, FAILED, "; ".join(problems))
    return CheckResult(DNS, OK, f"{hostname} CNAME -> {expected_target} (proxied)")


def access_drift(
    config: JSONObject,
    hostname: str,
    emails: Iterable[str],
    port: int,
    *,
    aud: str | None = None,
    origin: str = "",
    tunnel_access: bool = False,
    paths: Sequence[str] = (),
) -> tuple[list[str], bool]:
    """Problems with one app's route and its users' access, and whether its policies could be evaluated.

    Other allowed emails aren't a problem. ``aud`` is the audience the app itself
    expects; without one, the Access application's own is what the tunnel should check.
    ``tunnel_access`` requires the tunnel's own Access check, as published apps do.
    The tunnel must accept the AUDs of the applications for ``paths`` too.
    """
    hostname = dump.norm_host(hostname)
    problems = []
    known = True
    _, app = check_access_app(config, hostname)
    if app is None:
        problems.append("expected one matching Access application")
    else:
        if aud is not None and app.get("aud") != aud:
            problems.append("Access AUD mismatch")
        blocked, known = _not_allowed(app, emails)
        if blocked:
            problems.append(f"Access policies do not allow {', '.join(blocked)}")
        aud = aud or _str(app.get("aud"))
    ingress, _, rule = check_tunnel_ingress(config, hostname, port, origin)
    if ingress.status == FAILED:
        where = f"{origin}:{port}" if origin else f"HTTP port {port}"
        problems.append(f"expected one tunnel routing to {where}")
    if rule is not None and aud and (stale := _stale_aud_tag(rule, aud, path_audiences(config, hostname, paths))):
        problems.append(stale)
    elif rule is not None and tunnel_access and not access_enabled(rule):
        problems.append("tunnel Access check off")
    return problems, known


def _not_allowed(app: Mapping[str, Any], emails: Iterable[str]) -> tuple[list[str], bool]:
    """The emails the application's policies don't allow, and whether they could be evaluated for all of them."""
    policies = sorted(
        (p for p in _list(app.get("policies")) if isinstance(p, Mapping) and not service_tokens.is_service_auth(p)),
        key=_policy_sort_key,
    )
    blocked = []
    all_known = True
    for email in sorted({email.strip().lower() for email in emails}):
        policy, known = _decide(policies, email)
        if not known:
            all_known = False
        elif policy is None or policy.get("decision") != "allow":
            blocked.append(email)
    return blocked, all_known


def access_enabled(rule: Mapping[str, Any]) -> bool:
    origin_request = rule.get("originRequest")
    access = origin_request.get("access") if isinstance(origin_request, Mapping) else None
    return isinstance(access, Mapping) and bool(access.get("required") or access.get("audTag"))


def path_audiences(config: Mapping[str, Any], hostname: str, paths: Iterable[str] = ()) -> list[str]:
    """The AUDs of the applications for paths of ``hostname`` that exist: deploy's, the REST API's, then ``paths``'."""
    found = [
        deploy.app_aud(config, hostname),
        rest_api.app_aud(config, hostname),
        *(token_paths.app_aud(config, hostname, path) for path in paths),
    ]
    return [aud for aud in found if aud]


def _stale_aud_tag(rule: Mapping[str, Any], aud: str, others: Sequence[str]) -> str | None:
    """A problem with the ingress rule's cloudflared Access check, if it's on and doesn't expect ``aud``.

    It must expect the AUDs of the applications for the hostname's paths too.
    """
    if not access_enabled(rule):
        return None
    access = rule["originRequest"]["access"]
    if not deploy.same_audiences(access.get("audTag"), deploy.audiences(aud, *others)):
        return "tunnel audTag mismatch"
    return None


def check_config(
    config: JSONObject | Mapping[str, Any],
    *,
    hostname: str,
    emails: Sequence[str],
    port: int = DEFAULT_WEB_PORT,
    origin: str = "",
    tokens: Sequence[str] = (),
    paths: Sequence[TokenPath] = (),
    expected_aud: str = "",
    tunnel_access: bool = False,
    now: datetime | None = None,
) -> CheckReport:
    """Validate a normalized Cloudflare configuration dump against what netrecon, or another app, needs.

    A check that depends on an earlier one that found nothing to check is left out.
    The deploy and REST API applications are checked only if there's one at ``hostname``, and
    service tokens only if the app lists some or its application lets some in.
    Each of ``paths`` has an application of its own for its tokens.
    ``expected_aud`` is the AUD the app itself trusts, if known, and
    ``tunnel_access`` requires cloudflared's own Access check, as published apps do.
    """
    norm_hostname = dump.norm_host(hostname)
    expected_emails = {e.strip().lower() for e in emails if e.strip()}
    if not norm_hostname:
        raise ValueError("empty hostname")
    if not expected_emails:
        raise ValueError("no email addresses")

    team = team_domain(config)

    app_result, app = check_access_app(config, norm_hostname)
    results = [app_result]
    aud = None
    if app is not None:
        aud = _str(app.get("aud")).strip() or None
        if expected_aud:
            results.append(_check_aud(aud, expected_aud))
        results.append(check_policies(app, expected_emails))
        if tokens or service_tokens.service_auth_policies(app):
            results.append(check_service_tokens(config, app, tokens, now))
    if paths:
        results.append(check_token_paths(config, norm_hostname, paths, now))

    ingress_result, tunnel, rule = check_tunnel_ingress(config, norm_hostname, port, origin)
    results.append(ingress_result)
    others = path_audiences(config, norm_hostname, [path.path for path in paths])
    if rule is not None:
        results.append(_check_tunnel_access(rule, aud, team, others, required_on=tunnel_access))
    if tunnel is not None and _str(tunnel.get("id")).strip():
        results.append(check_dns(config, norm_hostname, tunnel))
    if deploy.find_apps(config, norm_hostname):
        results.append(check_deploy(config, norm_hostname, now))
    if rest_api.find_apps(config, norm_hostname):
        results.append(check_rest_api(config, norm_hostname, expected_emails, now))

    path_auds = {path.path: token_paths.app_aud(config, norm_hostname, path.path) for path in paths}
    return CheckReport(
        results=tuple(results),
        team_domain=team if app is not None else None,
        aud=aud,
        deploy_flags=deploy.install_flags(config, norm_hostname),
        rest_api_flags=rest_api.install_flags(config, norm_hostname),
        path_auds=tuple((path, found) for path, found in path_auds.items() if found),
    )


def check_deploy(config: Mapping[str, Any], hostname: str, now: datetime | None = None) -> CheckResult:
    """The deploy application: Service Auth for service tokens only, none expiring soon or cleaned up when idle."""
    found = deploy.drift(config, hostname, now=now)
    problems = found.problems + [
        service_tokens.expiry_note(token, now or datetime.now().astimezone()) for token in found.expiring
    ]
    if note := service_tokens.cleanup_note(config):
        problems.append(note)
    if problems:
        return CheckResult(DEPLOY, FAILED, "; ".join(problems))
    names = ", ".join(token.name or token.id for token in found.allowed) or "service tokens"
    return CheckResult(DEPLOY, OK, f"{deploy.domain(hostname)} lets in only {names}")


def check_rest_api(
    config: Mapping[str, Any], hostname: str, emails: set[str], now: datetime | None = None
) -> CheckResult:
    """The REST API application: Service Auth for service tokens and netrecon's users, none expiring or cleaned up."""
    found = rest_api.drift(config, hostname, now=now)
    problems = found.problems + [
        service_tokens.expiry_note(token, now or datetime.now().astimezone()) for token in found.expiring
    ]
    app = rest_api.find_app(config, hostname)
    if app is not None and (people := check_policies(app, emails)).status != OK:
        problems.append(people.detail)
    if note := service_tokens.cleanup_note(config):
        problems.append(note)
    if problems:
        return CheckResult(REST_API, FAILED, "; ".join(problems))
    names = ", ".join(token.name or token.id for token in found.allowed) or "service tokens"
    return CheckResult(REST_API, OK, f"{rest_api.domain(hostname)} lets in {names} and {', '.join(sorted(emails))}")


def check_token_paths(
    config: Mapping[str, Any],
    hostname: str,
    paths: Sequence[TokenPath],
    now: datetime | None = None,
) -> CheckResult:
    """Each path's application: Service Auth for only its tokens, with the AUD the app trusts, if set."""
    current = now or datetime.now().astimezone()
    problems = []
    for path in paths:
        found = token_paths.drift(config, hostname, path.path, path.tokens, aud=path.aud or None, now=current)
        problems += [f"{path.path}: {problem}" for problem in found.problems]
        problems += [f"{path.path}: {service_tokens.expiry_note(token, current)}" for token in found.expiring]
    if note := service_tokens.cleanup_note(config):
        problems.append(note)
    if problems:
        return CheckResult(TOKEN_PATHS, FAILED, "; ".join(problems))
    allowed = "; ".join(f"{path.path}: {', '.join(path.tokens)}" for path in paths)
    return CheckResult(TOKEN_PATHS, OK, f"service auth for {allowed}")


def _check_aud(aud: str | None, expected: str) -> CheckResult:
    if aud != expected:
        return CheckResult(ACCESS_AUD, FAILED, f"{aud or '<missing>'}, expected {expected}")
    return CheckResult(ACCESS_AUD, OK, expected)


def check_service_tokens(
    config: Mapping[str, Any], app: Mapping[str, Any], names: Sequence[str], now: datetime | None = None
) -> CheckResult:
    """The app's Service Auth policy: only the listed tokens, none expiring soon or cleaned up when idle."""
    current = now or datetime.now().astimezone()
    found = service_tokens.app_drift(config, app, names, current)
    problems = found.problems + [service_tokens.expiry_note(token, current) for token in found.expiring]
    if names and (note := service_tokens.cleanup_note(config)):
        problems.append(note)
    if problems:
        return CheckResult(SERVICE_TOKENS, FAILED, "; ".join(problems))
    return CheckResult(SERVICE_TOKENS, OK, f"service auth for {', '.join(sorted(names))}")


def _install_flags(report: CheckReport) -> list[str]:
    if report.team_domain and report.aud:
        extra = "".join(f" {flags}" for flags in (report.deploy_flags, report.rest_api_flags) if flags)
        return [f"install.py --cf-access-team={report.team_domain} --cf-access-aud={report.aud}{extra}"]
    if report.aud:
        return [f"install.py --cf-access-aud={report.aud} (team domain missing)"]
    if report.team_domain:
        return [f"install.py --cf-access-team={report.team_domain} (AUD missing)"]
    return []


def report_notes(report: CheckReport, *, install_flags: bool = True) -> list[str]:
    """install.py's flags if it's netrecon's report, else the AUDs the app should trust."""
    if install_flags:
        return _install_flags(report)
    if report.team_domain and report.aud:
        return [
            f"team={report.team_domain} aud={report.aud}",
            *(f"path={path} aud={aud}" for path, aud in report.path_auds),
        ]
    return []


def report_summary(report: CheckReport) -> str:
    failed = sum(1 for result in report.results if result.status != OK)
    if failed:
        return f"{failed} of {len(report.results)} checks failed"
    return f"All {len(report.results)} checks passed"


def format_report(report: CheckReport, *, install_flags: bool = True) -> str:
    """Format a ``CheckReport`` in terse ``install.py --check`` style, with install.py's flags if it's netrecon's."""
    lines = [f"{result.status.upper():8} {result.name}: {result.detail}" for result in report.results]
    lines += report_notes(report, install_flags=install_flags)
    lines.append(report_summary(report))
    return "\n".join(lines) + "\n"


def check_target(raw: JSONObject, target: App) -> CheckReport:
    """``check_config`` of one app against ``dump.fetch``'s result."""
    return check_config(
        dump.normalize(raw),
        hostname=target.hostname,
        emails=target.emails,
        port=target.port,
        origin=target.origin,
        tokens=target.service_tokens,
        paths=target.paths,
        expected_aud=target.aud,
        tunnel_access=bool(target.name),
    )


def print_reports(raw: JSONObject, targets: Sequence[App]) -> int:
    """Prints each app's report, netrecon's first, and returns the exit status."""
    reports = [check_target(raw, target) for target in targets]
    for target, report in zip(targets, reports, strict=True):
        if len(targets) > 1:
            print(f"{target.hostname}:")
        print(format_report(report, install_flags=not target.name), end="")
    return 0 if all(report.ok for report in reports) else 1
