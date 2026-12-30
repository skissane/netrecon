from typing import Any

import pytest

from netrecon.cloudflare import check, dump
from netrecon.cloudflare.api import Client, JSONObject
from tests.cloudflare.fake_api import TOKEN, FakeAPI

HOST = "netrecon.example.com"
OWNER = "owner@example.com"
PARTNER = "partner@example.com"
TUNNEL_ID = "11111111-2222-3333-4444-555555555555"
AUD = "aaaa"
TEAM = "https://example.cloudflareaccess.com"


def base_config(
    *,
    organization: dict[str, Any] | None = None,
    access_apps: list[Any] | None = None,
    tunnels: list[Any] | None = None,
    dns_records: list[Any] | None = None,
) -> JSONObject:
    return {
        "organization": (
            organization
            if organization is not None
            else {"name": "example", "auth_domain": "example.cloudflareaccess.com"}
        ),
        "access_apps": (
            access_apps
            if access_apps is not None
            else [
                {
                    "id": "app-1",
                    "name": "netrecon",
                    "domain": HOST,
                    "type": "self_hosted",
                    "aud": AUD,
                    "policies": [
                        {
                            "id": "pol-1",
                            "name": "Owner",
                            "decision": "allow",
                            "precedence": 1,
                            "include": [{"email": {"email": OWNER}}],
                            "exclude": [],
                            "require": [],
                        },
                        {
                            "id": "pol-2",
                            "name": "Deny",
                            "decision": "deny",
                            "precedence": 2,
                            "include": [{"everyone": {}}],
                        },
                    ],
                }
            ]
        ),
        "tunnels": (
            tunnels
            if tunnels is not None
            else [
                {
                    "id": TUNNEL_ID,
                    "name": "home",
                    "configuration": {
                        "config": {
                            "ingress": [
                                {"hostname": HOST, "service": "http://localhost:8000", "originRequest": {}},
                                {"service": "http_status:404"},
                            ]
                        }
                    },
                }
            ]
        ),
        "dns_records": (
            dns_records
            if dns_records is not None
            else [
                {
                    "id": "rec-1",
                    "name": HOST,
                    "type": "CNAME",
                    "content": f"{TUNNEL_ID}.cfargotunnel.com",
                    "proxied": True,
                }
            ]
        ),
    }


def result_by_name(report: check.CheckReport, name: str) -> check.CheckResult:
    for result in report.results:
        if result.name == name:
            return result
    raise AssertionError(f"no check result named {name!r}")


def test_fixture_passes() -> None:
    config = dump.normalize(dump.fetch(Client(TOKEN, FakeAPI())))
    report = check.check_config(config, hostname=HOST, emails=[OWNER])
    assert report.ok
    assert report.team_domain == TEAM
    assert report.aud == AUD
    assert [r.name for r in report.results] == [
        "Access app",
        "Access policies",
        "Tunnel ingress",
        "Tunnel Access",
        "DNS",
    ]
    formatted = check.format_report(report)
    assert f"install.py --cf-access-team={TEAM} --cf-access-aud={AUD}" in formatted
    assert formatted.endswith("All 5 checks passed\n")


def test_access_app_matches_self_hosted_domains_and_destinations() -> None:
    for field in ("self_hosted_domains", "destinations"):
        app: dict[str, Any] = {
            "id": "app-1",
            "name": "netrecon",
            "domain": "other.example.com",
            "type": "self_hosted",
            "aud": AUD,
            "policies": [
                {
                    "id": "pol-1",
                    "name": "Owner",
                    "decision": "allow",
                    "precedence": 1,
                    "include": [{"email": {"email": OWNER}}],
                }
            ],
        }
        if field == "self_hosted_domains":
            app["self_hosted_domains"] = [f"https://{HOST}/"]
        else:
            app["destinations"] = [{"uri": f"{HOST}/*"}, "not-a-mapping"]
        report = check.check_config(base_config(access_apps=[app]), hostname=f"  {HOST.upper()}. ", emails=[OWNER])
        assert report.ok
        assert result_by_name(report, "Access app").status == check.OK


def test_access_app_wildcard_and_exact_precedence() -> None:
    wildcard_app: dict[str, Any] = {
        "id": "app-w",
        "name": "Wildcard",
        "domain": "*.example.com",
        "type": "self_hosted",
        "aud": "wwww",
        "policies": [
            {
                "id": "pol-1",
                "name": "Owner",
                "decision": "allow",
                "precedence": 1,
                "include": [{"email": {"email": OWNER}}],
            }
        ],
    }
    report = check.check_config(base_config(access_apps=[wildcard_app]), hostname=HOST, emails=[OWNER])
    assert report.ok
    assert report.aud == "wwww"

    # Wildcard should not match multi-level subdomains.
    deep_report = check.check_config(
        base_config(access_apps=[wildcard_app]), hostname="a.b.example.com", emails=[OWNER]
    )
    assert result_by_name(deep_report, "Access app").status == check.FAILED

    # Exact match wins over wildcard.
    exact_app = base_config()["access_apps"][0]
    both = check.check_config(base_config(access_apps=[wildcard_app, exact_app]), hostname=HOST, emails=[OWNER])
    assert both.ok
    assert both.aud == AUD


def test_access_app_skips_app_launcher_and_bookmark_and_path_scoped() -> None:
    apps: list[dict[str, Any]] = [
        {"id": "app-l", "name": "Launcher", "domain": HOST, "type": "app_launcher", "aud": "llll"},
        {"id": "app-b", "name": "Bookmark", "domain": HOST, "type": "bookmark", "aud": "bbbb"},
        {"id": "app-p", "name": "API only", "domain": f"{HOST}/api", "type": "self_hosted", "aud": "pppp"},
        {"id": "app-bad", "name": "Malformed", "domain": "http://[bad", "type": "self_hosted", "aud": "xxxx"},
    ]
    report = check.check_config(base_config(access_apps=apps), hostname=HOST, emails=[OWNER])
    assert not report.ok
    assert report.aud is None
    assert report.team_domain is None
    assert "no Access application covers" in result_by_name(report, "Access app").detail
    assert [r.name for r in report.results] == ["Access app", "Tunnel ingress", "Tunnel Access", "DNS"]


def test_access_app_multiple_matches_fails() -> None:
    app1 = base_config()["access_apps"][0]
    app2 = {**app1, "id": "app-2", "name": "Duplicate"}
    report = check.check_config(base_config(access_apps=[app1, app2]), hostname=HOST, emails=[OWNER])
    assert not report.ok
    res = result_by_name(report, "Access app")
    assert res.status == check.FAILED
    assert "multiple Access applications cover" in res.detail
    assert "netrecon (app-1)" in res.detail
    assert "Duplicate (app-2)" in res.detail


def test_policies_multiple_emails_and_reusable() -> None:
    app = base_config()["access_apps"][0]
    app["policies"] = [
        {
            "id": "pol-1",
            "name": "Household",
            "decision": "allow",
            "precedence": 1,
            "reusable": True,
            "include": [{"email": {"email": OWNER.upper()}}, {"email": {"email": PARTNER}}],
        }
    ]
    report = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER, PARTNER])
    assert report.ok
    assert result_by_name(report, "Access policies").detail == f"allows only {OWNER}, {PARTNER}"


def test_policies_empty_fails() -> None:
    app = base_config()["access_apps"][0]
    app["policies"] = []
    report = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER])
    assert result_by_name(report, "Access policies") == check.CheckResult(
        "Access policies", check.FAILED, "no policies configured"
    )


def test_policies_bypass_and_unsupported_decision_fail() -> None:
    app = base_config()["access_apps"][0]
    app["policies"] = [
        {"id": "p1", "name": "Open", "decision": "bypass", "precedence": 1, "include": [{"everyone": {}}]},
        {
            "id": "p2",
            "name": "Service",
            "decision": "isolate",
            "precedence": 2,
            "include": [{"everyone": {}}],
        },
        {
            "id": "p4",
            "name": "Tokens",
            "decision": "non_identity",
            "precedence": 4,
            "include": [{"any_valid_service_token": {}}],
        },
        {"id": "p3", "name": "Owner", "decision": "allow", "precedence": 3, "include": [{"email": {"email": OWNER}}]},
    ]
    report = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER])
    detail = result_by_name(report, "Access policies").detail
    assert 'bypass policy "Open"' in detail
    assert 'unsupported policy decision "isolate" in "Service"' in detail
    # Service Auth applies only to service tokens, so it's checked on its own.
    assert "Tokens" not in detail
    tokens = result_by_name(report, "Service tokens")
    assert (tokens.status, tokens.detail) == (check.FAILED, 'unexpected service auth policy "Tokens"')


def test_policies_allow_everyone_or_non_email_rule_fails() -> None:
    app = base_config()["access_apps"][0]
    app["policies"] = [
        {
            "id": "p1",
            "name": "Too wide",
            "decision": "allow",
            "precedence": 1,
            "include": [
                {"everyone": {}},
                {"email_domain": {"domain": "example.com"}},
                {"email": {"email": OWNER}},
            ],
        },
        {"id": "p2", "name": "Empty", "decision": "allow", "precedence": 2, "include": []},
        {"id": "p3", "name": "Bad", "decision": "allow", "precedence": 3, "include": [{}]},
    ]
    report = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER])
    detail = result_by_name(report, "Access policies").detail
    assert 'allow policy "Too wide" includes everyone' in detail
    assert 'allow policy "Too wide" has non-email rule: email_domain' in detail
    assert 'allow policy "Empty" has no include rules' in detail
    assert 'allow policy "Bad" has invalid include rule' in detail
    assert 'cannot evaluate "Too wide": email_domain' not in detail


def test_policies_earlier_deny_and_exclude_block_expected_email() -> None:
    app = base_config()["access_apps"][0]
    app["policies"] = [
        {"id": "p1", "name": "Block all", "decision": "deny", "precedence": 1, "include": [{"everyone": {}}]},
        {"id": "p2", "name": "Owner", "decision": "allow", "precedence": 2, "include": [{"email": {"email": OWNER}}]},
    ]
    report = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER])
    detail = result_by_name(report, "Access policies").detail
    assert detail == f'deny policy "Block all" blocks {OWNER}'

    # Exclude removes expected email from allow policy.
    app["policies"] = [
        {
            "id": "p1",
            "name": "Owner",
            "decision": "allow",
            "precedence": 1,
            "include": [{"email": {"email": OWNER}}],
            "exclude": [{"email": {"email": OWNER}}],
        }
    ]
    report2 = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER])
    assert f"missing allowed emails: {OWNER}" in result_by_name(report2, "Access policies").detail

    # Exclude everyone clears policy emails.
    app["policies"][0]["exclude"] = [{"everyone": {}}]
    report3 = check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER])
    assert f"missing allowed emails: {OWNER}" in result_by_name(report3, "Access policies").detail


def test_policies_unexpected_and_missing_emails() -> None:
    report = check.check_config(base_config(), hostname=HOST, emails=[PARTNER])
    detail = result_by_name(report, "Access policies").detail
    assert f"unexpected allowed emails: {OWNER}" in detail
    assert f"missing allowed emails: {PARTNER}" in detail


@pytest.mark.parametrize(
    ("service", "port", "expected_ok"),
    [
        ("http://localhost:8000", 8000, True),
        ("http://127.0.0.1:8000", 8000, True),
        ("http://[::1]:8000", 8000, True),
        ("http://localhost:9000", 9000, True),
        ("http://localhost:8000", 9000, False),
        ("https://localhost:8000", 8000, False),
        ("http_status:404", 8000, False),
        ("http://localhost:notaport", 8000, False),
    ],
)
def test_tunnel_ingress_services(service: str, port: int, expected_ok: bool) -> None:
    cfg = base_config()
    cfg["tunnels"][0]["configuration"]["config"]["ingress"][0]["service"] = service
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER], port=port)
    res = result_by_name(report, "Tunnel ingress")
    assert (res.status == check.OK) is expected_ok


def test_tunnel_ingress_handles_null_configs_missing_multiple_and_path_scoped() -> None:
    # Local tunnel (configuration: None) and remote tunnel with config: None are skipped safely.
    tunnels: list[dict[str, Any]] = [
        {"id": "t-local", "name": "local", "configuration": None},
        {"id": "t-empty", "name": "empty", "configuration": {"config": None}},
    ]
    report = check.check_config(base_config(tunnels=tunnels), hostname=HOST, emails=[OWNER])
    assert "no tunnel ingress rule" in result_by_name(report, "Tunnel ingress").detail
    assert [r.name for r in report.results] == ["Access app", "Access policies", "Tunnel ingress"]
    assert check.format_report(report).endswith("1 of 3 checks failed\n")

    # Two tunnels naming the hostname.
    dup_tunnels = base_config()["tunnels"] + [{**base_config()["tunnels"][0], "id": "t-2", "name": "spare"}]
    report_dup = check.check_config(base_config(tunnels=dup_tunnels), hostname=HOST, emails=[OWNER])
    assert result_by_name(report_dup, "Tunnel ingress").detail == (
        f"multiple tunnels route {HOST}: home ({TUNNEL_ID}), spare (t-2)"
    )

    # Only a path-scoped rule names the hostname: the catch-all serves its root.
    path_tunnels = base_config()["tunnels"]
    path_tunnels[0]["configuration"]["config"]["ingress"][0]["path"] = "/api"
    report_path = check.check_config(base_config(tunnels=path_tunnels), hostname=HOST, emails=[OWNER])
    assert "routes netrecon.example.com to http_status:404" in result_by_name(report_path, "Tunnel ingress").detail

    # Path-scoped rules and no catch-all.
    del path_tunnels[0]["configuration"]["config"]["ingress"][1]
    report_paths = check.check_config(base_config(tunnels=path_tunnels), hostname=HOST, emails=[OWNER])
    assert (
        result_by_name(report_paths, "Tunnel ingress").detail
        == f"tunnel home ({TUNNEL_ID}) routes only some paths of {HOST}"
    )
    assert [r.name for r in report_paths.results][-1] == "DNS"


@pytest.mark.parametrize(
    "team_name", ["example", "example.cloudflareaccess.com", "https://EXAMPLE.cloudflareaccess.com/"]
)
def test_tunnel_access_matching_aud_and_team(team_name: str) -> None:
    cfg = base_config()
    cfg["tunnels"][0]["configuration"]["config"]["ingress"][0]["originRequest"] = {
        "access": {"required": True, "audTag": [AUD], "teamName": team_name}
    }
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert report.ok
    assert result_by_name(report, "Tunnel Access").status == check.OK


def test_tunnel_access_disabled_empty_passes() -> None:
    cfg = base_config()
    cfg["tunnels"][0]["configuration"]["config"]["ingress"][0]["originRequest"] = {
        "access": {"required": False, "audTag": [], "teamName": ""}
    }
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert report.ok
    assert result_by_name(report, "Tunnel Access").detail == "not enabled on ingress rule"


def test_tunnel_access_stale_aud_and_wrong_team_fail() -> None:
    cfg = base_config()
    cfg["tunnels"][0]["configuration"]["config"]["ingress"][0]["originRequest"] = {
        "access": {"required": True, "audTag": ["old-aud"], "teamName": "wrong.cloudflareaccess.com"}
    }
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert not report.ok
    detail = result_by_name(report, "Tunnel Access").detail
    assert "stale originRequest.access.audTag ['old-aud'] != ['aaaa']" in detail
    assert "does not match example.cloudflareaccess.com" in detail
    # install.py flags are still printed so the stale AUD is easy to spot.
    formatted = check.format_report(report)
    assert f"install.py --cf-access-team={TEAM} --cf-access-aud={AUD}" in formatted
    assert formatted.endswith("1 of 5 checks failed\n")


def test_tunnel_access_extra_aud_and_required_false_and_missing_fields() -> None:
    cfg = base_config()
    cfg["tunnels"][0]["configuration"]["config"]["ingress"][0]["originRequest"] = {
        "access": {"required": False, "audTag": [AUD, "stale"], "teamName": ""}
    }
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    detail = result_by_name(report, "Tunnel Access").detail
    assert "originRequest.access.required is false" in detail
    assert "stale originRequest.access.audTag" in detail
    assert "originRequest.access.teamName is missing" in detail

    # Missing app_aud and missing org auth_domain.
    cfg2 = base_config(organization={}, access_apps=[])
    cfg2["tunnels"][0]["configuration"]["config"]["ingress"][0]["originRequest"] = {
        "access": {"required": True, "audTag": [AUD], "teamName": "example"}
    }
    report2 = check.check_config(cfg2, hostname=HOST, emails=[OWNER])
    detail2 = result_by_name(report2, "Tunnel Access").detail
    assert "cannot verify originRequest.access.audTag" in detail2
    assert "cannot verify originRequest.access.teamName" in detail2


def test_dns_validation_cases() -> None:
    # Missing DNS record.
    report_missing = check.check_config(base_config(dns_records=[]), hostname=HOST, emails=[OWNER])
    assert "no DNS record" in result_by_name(report_missing, "DNS").detail

    # Wrong record type.
    report_a = check.check_config(
        base_config(dns_records=[{"name": HOST, "type": "A", "content": "192.0.2.1", "proxied": True}]),
        hostname=HOST,
        emails=[OWNER],
    )
    assert "expected CNAME, found A" in result_by_name(report_a, "DNS").detail

    # Wrong tunnel target.
    report_wrong = check.check_config(
        base_config(
            dns_records=[{"name": HOST, "type": "CNAME", "content": "other.cfargotunnel.com", "proxied": True}]
        ),
        hostname=HOST,
        emails=[OWNER],
    )
    assert "CNAME points to other.cfargotunnel.com" in result_by_name(report_wrong, "DNS").detail

    # Unproxied CNAME.
    report_unproxied = check.check_config(
        base_config(
            dns_records=[{"name": HOST, "type": "CNAME", "content": f"{TUNNEL_ID}.cfargotunnel.com", "proxied": False}]
        ),
        hostname=HOST,
        emails=[OWNER],
    )
    assert "record is not proxied" in result_by_name(report_unproxied, "DNS").detail

    # Conflicting multiple records.
    report_multi = check.check_config(
        base_config(
            dns_records=[
                {"name": HOST, "type": "CNAME", "content": f"{TUNNEL_ID}.cfargotunnel.com", "proxied": True},
                {"name": HOST, "type": "TXT", "content": "v=spf1 -all", "proxied": False},
            ]
        ),
        hostname=HOST,
        emails=[OWNER],
    )
    assert "multiple DNS records" in result_by_name(report_multi, "DNS").detail


def test_format_report_partial_install_flags() -> None:
    # Only AUD present (missing org auth_domain).
    report_aud_only = check.check_config(base_config(organization={}), hostname=HOST, emails=[OWNER])
    assert f"install.py --cf-access-aud={AUD} (team domain missing)" in check.format_report(report_aud_only)

    # Only team domain present (app missing aud).
    cfg = base_config()
    del cfg["access_apps"][0]["aud"]
    report_team_only = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert f"install.py --cf-access-team={TEAM} (AUD missing)" in check.format_report(report_team_only)

    # Neither present (no app matched): no install.py line printed.
    report_none = check.check_config(base_config(access_apps=[]), hostname=HOST, emails=[OWNER])
    assert "install.py" not in check.format_report(report_none)


def test_defensive_edge_cases() -> None:
    # Organization auth_domain already has scheme.
    cfg = base_config(organization={"auth_domain": "https://EXAMPLE.cloudflareaccess.com/"})
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert report.ok
    assert report.team_domain == TEAM

    # Non-mapping items, missing domain/name/id, empty destination uri, non-matching wildcard, and bare path.
    cfg_apps = base_config(
        access_apps=[
            "not-a-dict",
            {
                "domain": "",
                "self_hosted_domains": ["/", "*.example.net"],
                "destinations": [{"uri": ""}, {"uri": HOST}],
                "type": "self_hosted",
                "aud": AUD,
                "policies": [
                    {
                        "decision": "allow",
                        "precedence": 1,
                        "include": [{"email": {"email": OWNER}}],
                    }
                ],
            },
        ]
    )
    report_apps = check.check_config(cfg_apps, hostname=HOST, emails=[OWNER])
    assert report_apps.ok
    assert "<unnamed>" in result_by_name(report_apps, "Access app").detail

    # Malformed email rule value (not a mapping).
    cfg_bad_email = base_config()
    cfg_bad_email["access_apps"][0]["policies"] = [
        {"name": "BadEmail", "decision": "allow", "precedence": 1, "include": [{"email": "not-a-dict"}]}
    ]
    report_bad_email = check.check_config(cfg_bad_email, hostname=HOST, emails=[OWNER])
    assert "non-email rule: email" in result_by_name(report_bad_email, "Access policies").detail

    # Non-mapping tunnel, non-list ingress, non-mapping ingress rule.
    cfg_tunnels = base_config(
        tunnels=[
            "not-a-dict",
            {"id": "t1", "configuration": {"config": {"ingress": "not-a-list"}}},
            {
                "id": TUNNEL_ID,
                "name": "home",
                "configuration": {
                    "config": {
                        "ingress": [
                            "not-a-dict",
                            {
                                "hostname": HOST,
                                "service": "http://localhost:8000",
                                "originRequest": {
                                    "access": {"required": True, "audTag": "not-a-list", "teamName": "http://[bad"}
                                },
                            },
                        ]
                    }
                },
            },
        ]
    )
    report_tunnels = check.check_config(cfg_tunnels, hostname=HOST, emails=[OWNER])
    ta_detail = result_by_name(report_tunnels, "Tunnel Access").detail
    assert "audTag is missing or invalid" in ta_detail
    assert "does not match example.cloudflareaccess.com" in ta_detail


def test_tunnel_ingress_first_match_and_wildcards() -> None:
    # An earlier path-scoped rule for the hostname doesn't hide the whole-host rule.
    cfg = base_config()
    ingress = cfg["tunnels"][0]["configuration"]["config"]["ingress"]
    ingress.insert(0, {"hostname": HOST, "path": "/other", "service": "http://localhost:9"})
    ingress.insert(0, {"hostname": "other.example.com", "service": "http://localhost:9"})
    assert check.check_config(cfg, hostname=HOST, emails=[OWNER]).ok

    # The first whole-host rule wins.
    ingress.insert(2, {"hostname": HOST, "service": "http://localhost:9"})
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert "to http://localhost:9, expected port 8000" in result_by_name(report, "Tunnel ingress").detail

    # A wildcard ingress hostname covers any depth of subdomain, as in cloudflared.
    for name in ("*.example.com", "*.EXAMPLE.com."):
        wild = base_config()
        wild["tunnels"][0]["configuration"]["config"]["ingress"][0]["hostname"] = name
        assert check.check_config(wild, hostname=HOST, emails=[OWNER]).ok
    deep = base_config(
        access_apps=[{**base_config()["access_apps"][0], "domain": "a.b.example.com"}],
        dns_records=[{**base_config()["dns_records"][0], "name": "a.b.example.com"}],
    )
    deep["tunnels"][0]["configuration"]["config"]["ingress"][0]["hostname"] = "*.example.com"
    assert check.check_config(deep, hostname="a.b.example.com", emails=[OWNER]).ok

    # An exact rule in one tunnel wins over a wildcard in another.
    other = {
        "id": "t-w",
        "name": "wild",
        "configuration": {"config": {"ingress": [{"hostname": "*.example.com", "service": "http://localhost:9"}]}},
    }
    unrelated = {
        "id": "t-u",
        "name": "unrelated",
        "configuration": {"config": {"ingress": [{"hostname": "other.example.com", "service": "http://localhost:9"}]}},
    }
    both = base_config(tunnels=[*base_config()["tunnels"], other, unrelated])
    assert check.check_config(both, hostname=HOST, emails=[OWNER]).ok

    # A wildcard needs a label before its suffix.
    bare = base_config()
    bare["tunnels"][0]["configuration"]["config"]["ingress"][0]["hostname"] = "*.netrecon.example.com"
    assert (
        "no tunnel ingress rule"
        in result_by_name(check.check_config(bare, hostname=HOST, emails=[OWNER]), "Tunnel ingress").detail
    )


def test_tunnel_ingress_default_http_port() -> None:
    cfg = base_config()
    cfg["tunnels"][0]["configuration"]["config"]["ingress"][0]["service"] = "http://localhost"
    assert check.check_config(cfg, hostname=HOST, emails=[OWNER], port=80).ok
    assert not check.check_config(cfg, hostname=HOST, emails=[OWNER]).ok


def test_dns_skipped_without_tunnel_id() -> None:
    cfg = base_config()
    del cfg["tunnels"][0]["id"]
    report = check.check_config(cfg, hostname=HOST, emails=[OWNER])
    assert "DNS" not in [r.name for r in report.results]


@pytest.mark.parametrize(("hostname", "emails"), [(" . ", [OWNER]), (HOST, []), (HOST, [" "])])
def test_check_config_rejects_empty_input(hostname: str, emails: list[str]) -> None:
    config = base_config()
    with pytest.raises(ValueError, match="empty hostname|no email addresses"):
        check.check_config(config, hostname=hostname, emails=emails)


def owner_policy(**extra: Any) -> dict[str, Any]:
    return {
        "id": "p",
        "name": "Owner",
        "decision": "allow",
        "precedence": 2,
        "include": [{"email": {"email": OWNER}}],
        **extra,
    }


def policies_detail(*policies: dict[str, Any]) -> str:
    app = base_config()["access_apps"][0]
    app["policies"] = list(policies)
    return result_by_name(
        check.check_config(base_config(access_apps=[app]), hostname=HOST, emails=[OWNER]), "Access policies"
    ).detail


def test_policies_require_rules() -> None:
    assert policies_detail(owner_policy(require=[{"email": {"email": OWNER}}])) == f"allows only {OWNER}"
    assert policies_detail(owner_policy(require=[{"email": {"email": PARTNER}}])) == f"missing allowed emails: {OWNER}"
    assert policies_detail(owner_policy(require=[{"geo": {"country_code": "ZZ"}}])) == 'cannot evaluate "Owner": geo'


def test_policies_rules_that_cannot_be_evaluated() -> None:
    assert policies_detail(owner_policy(exclude=[{"email_domain": {"domain": "example.com"}}])) == (
        'cannot evaluate "Owner": email_domain'
    )
    deny_domain = {"id": "d", "name": "Block", "decision": "deny", "precedence": 1, "include": [{"email_domain": {}}]}
    assert policies_detail(deny_domain, owner_policy()) == 'cannot evaluate "Block": email_domain'
    deny_geo = {
        "id": "d",
        "name": "Geo",
        "decision": "deny",
        "precedence": 1,
        "include": [{"everyone": {}}],
        "require": [{"geo": {"country_code": "ZZ"}}, {}],
    }
    assert policies_detail(deny_geo, owner_policy()) == 'cannot evaluate "Geo": <invalid>, geo'


def test_policies_deny_for_someone_else_and_no_match() -> None:
    deny_partner = {
        "id": "d",
        "name": "Block",
        "decision": "deny",
        "precedence": 1,
        "include": [{"email": {"email": PARTNER}}],
    }
    assert policies_detail(deny_partner, owner_policy()) == f"allows only {OWNER}"
    excluded = owner_policy(exclude=[{"email": {"email": OWNER}}])
    assert policies_detail(excluded) == f"missing allowed emails: {OWNER}"
    assert policies_detail(owner_policy(exclude=["not-a-dict"])) == 'cannot evaluate "Owner": <invalid>'

    # Someone else an allow policy lists but a deny or require rule keeps out.
    both = owner_policy(include=[{"email": {"email": OWNER}}, {"email": {"email": PARTNER}}])
    assert policies_detail(deny_partner, both) == f"allows only {OWNER}"
    required = {**both, "require": [{"email": {"email": OWNER}}]}
    assert policies_detail(required) == f"allows only {OWNER}"


def test_access_drift_without_app() -> None:
    config: JSONObject = {"access_apps": [], "tunnels": []}
    problems, known = check.access_drift(config, "netrecon.example.com", ["owner@example.com"], 8000, aud="aaaa")
    assert problems == ["expected one matching Access application", "expected one tunnel routing to HTTP port 8000"]
    assert known


def test_expected_aud_and_tunnel_access() -> None:
    report = check.check_config(base_config(), hostname=HOST, emails=[OWNER], expected_aud=AUD, tunnel_access=True)
    assert result_by_name(report, "Access AUD") == check.CheckResult("Access AUD", check.OK, AUD)
    # Published apps need cloudflared's own check of the JWT.
    detail = "not enabled on ingress rule"
    assert result_by_name(report, "Tunnel Access") == check.CheckResult("Tunnel Access", check.FAILED, detail)


def test_route_drift() -> None:
    config = base_config()
    assert check.route_drift(config, HOST, 8000) == []
    config["dns_records"][0]["proxied"] = False
    assert check.route_drift(config, HOST, 8000) == ["record is not proxied"]
    # Without cloudflared's Access check, the team name isn't checked.
    config["dns_records"] = []
    assert check.route_drift(config, f"{HOST}.", 8000) == [f"no DNS record for {HOST}"]

    rule = config["tunnels"][0]["configuration"]["config"]["ingress"][0]
    rule["originRequest"] = {"access": {"required": True, "audTag": [AUD], "teamName": "other"}}
    config["dns_records"] = base_config()["dns_records"]
    detail = "originRequest.access.teamName 'other' does not match example.cloudflareaccess.com"
    assert check.route_drift(config, HOST, 8000) == [detail]
    rule["originRequest"]["access"]["teamName"] = "example"
    assert check.route_drift(config, HOST, 8000) == []
    detail = "cannot verify originRequest.access.teamName without organization auth_domain"
    assert check.route_drift({**config, "organization": None}, HOST, 8000) == [detail]
    # No route: access_drift reports it.
    assert check.route_drift(config, "missing.example.com", 8000) == []


def test_report_notes_and_summary() -> None:
    report = check.check_config(base_config(), hostname=HOST, emails=[OWNER])
    assert check.report_notes(report) == [f"install.py --cf-access-team={TEAM} --cf-access-aud={AUD}"]
    assert check.report_notes(report, install_flags=False) == [f"team={TEAM} aud={AUD}"]
    assert check.report_summary(report) == "All 5 checks passed"
    report = check.check_config(base_config(dns_records=[]), hostname=HOST, emails=[OWNER])
    assert check.report_summary(report) == "1 of 5 checks failed"
    report = check.check_config(base_config(access_apps=[]), hostname=HOST, emails=[OWNER])
    assert check.report_notes(report, install_flags=False) == []
