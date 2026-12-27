import pytest

from netrecon.cloudflare import dump
from netrecon.cloudflare.api import Client, CloudflareError
from tests.cloudflare.fake_api import FIXTURES, TOKEN, FakeAPI, load_responses

ACCOUNT = "/accounts/0123456789abcdef0123456789abcdef"


def test_dump_matches_fixture() -> None:
    raw = dump.fetch(Client(TOKEN, FakeAPI()))
    assert dump.to_yaml(dump.normalize(raw)) == (FIXTURES / "dump.yaml").read_text()


def test_fetch_skips_locally_managed_tunnel_configuration() -> None:
    api = FakeAPI()
    dump.fetch(Client(TOKEN, api))
    assert not any("66666666" in request for request in api.requests)


def test_fetch_account_by_name() -> None:
    responses = load_responses()
    responses["/accounts"].append({"id": "other", "name": "Other"})
    raw = dump.fetch(Client(TOKEN, FakeAPI(responses)), "Example Account")
    assert raw["account"]["id"] == "0123456789abcdef0123456789abcdef"


def test_fetch_error() -> None:
    responses = load_responses()
    del responses[f"{ACCOUNT}/access/organizations"]
    client = Client(TOKEN, FakeAPI(responses))
    with pytest.raises(CloudflareError, match="^GET .*/access/organizations: 7003 Not found$"):
        dump.fetch(client)


@pytest.mark.parametrize(
    ("accounts", "wanted", "message"),
    [
        ([], None, "no accounts"),
        ([{"id": "a", "name": "A"}], "b", "no such account: b"),
        (
            [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}],
            None,
            r"several accounts; use --account: a \(A\), b \(B\)",
        ),
    ],
)
def test_select_account_errors(accounts: list[dict[str, str]], wanted: str | None, message: str) -> None:
    with pytest.raises(CloudflareError, match=f"^{message}$"):
        dump.select_account(accounts, wanted)


def test_select_account() -> None:
    accounts = [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}]
    assert dump.select_account(accounts, "b") == accounts[1]
    assert dump.select_account(accounts[:1], None) == accounts[0]


def test_clean_redacts_and_drops() -> None:
    assert dump.clean(
        {
            "zeta": [
                {"TunnelSecret": "x", "api_token": "y", "sp_private_key": "k", "client_secret": None, "password": ""}
            ],
            "id": "i",
            "name": "n",
            "modified_on": "t",
            "tags_modified_on": "t",
            "status": "healthy",
            "secret": "z",
        }
    ) == {
        "name": "n",
        "id": "i",
        "secret": "<redacted>",
        "zeta": [
            {
                "TunnelSecret": "<redacted>",
                "api_token": "<redacted>",
                "sp_private_key": "<redacted>",
                "client_secret": None,
                "password": "",
            }
        ],
    }


def test_normalize_empty() -> None:
    assert dump.normalize({}) == {
        "account": {"name": None, "id": None},
        "organization": {},
        "identity_providers": [],
        "access_apps": [],
        "tunnels": [],
        "dns_records": [],
        "service_tokens": [],
    }


def test_tunnel_hostnames() -> None:
    raw = {
        "apps": [
            {"domain": "App.example.com/path", "destinations": [{"uri": "dest.example.com"}, "junk"]},
            {"self_hosted_domains": ["self.example.com"], "domain": None},
        ],
        "tunnels": [
            {"configuration": {"config": {"ingress": [{"hostname": "T.example.com"}, {"service": "x"}, "junk"]}}},
            {"configuration": None},
            {"configuration": {"config": None}},
        ],
    }
    assert dump.tunnel_hostnames(raw) == {"app.example.com", "dest.example.com", "self.example.com", "t.example.com"}


@pytest.mark.parametrize(
    ("domain", "host"),
    [
        ("https://App.example.com/path", "app.example.com"),
        ("app.example.com:8443/path", "app.example.com"),
        ("*.example.com", "*.example.com"),
        ("[bad", "[bad"),
    ],
)
def test_app_domains_with_scheme_port_or_path(domain: str, host: str) -> None:
    assert dump.tunnel_hostnames({"apps": [{"domain": domain}]}) == {host}


def test_normalize_keeps_only_tunnel_records() -> None:
    raw = {
        "tunnels": [{"name": "t", "configuration": {"config": {"ingress": [{"hostname": "a.example.com"}]}}}],
        "zones": [
            {
                "name": "example.com",
                "dns_records": [
                    {"name": "A.example.com", "type": "A", "content": "192.0.2.1"},
                    {"name": "b.example.com", "type": "CNAME", "content": "x.CFARGOTUNNEL.com"},
                    {"name": "c.example.com", "type": "A", "content": "192.0.2.2"},
                ],
            }
        ],
    }
    assert [r["name"] for r in dump.normalize(raw)["dns_records"]] == ["A.example.com", "b.example.com"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain.example.com", "plain.example.com"),
        ("http://localhost:8000/p", "http://localhost:8000/p"),
        ("owner@example.com", "owner@example.com"),
        ("true", '"true"'),
        ("No", '"No"'),
        ("null", '"null"'),
        ("24h", '"24h"'),
        ("1.5", '"1.5"'),
        ("*.example.com", '"*.example.com"'),
        ("a: b", '"a: b"'),
        ("a:", '"a:"'),
        ("x #y", '"x #y"'),
        ("", '""'),
        ('q"\\\n\t\r\x01\x7f', '"q\\"\\\\\\n\\t\\r\\u0001\\u007f"'),
        ("a\x85b\u2028c\u2029d\x9fé", '"a\\u0085b\\u2028c\\u2029d\\u009fé"'),
        (None, "null"),
        (True, "true"),
        (False, "false"),
        (3, "3"),
        (2.5, "2.5"),
        ({}, "{}"),
        ([], "[]"),
    ],
)
def test_yaml_scalars(value: object, expected: str) -> None:
    assert dump.to_yaml({"k": value}) == f"k: {expected}\n"


def test_yaml_nesting() -> None:
    value = {"a": [{"b": 1, "c": [2, [3, 4]]}, [], {}], "d": {"e": {"f": None}}}
    assert dump.to_yaml(value) == (
        "a:\n  - b: 1\n    c:\n      - 2\n      - - 3\n        - 4\n  - []\n  - {}\nd:\n  e:\n    f: null\n"
    )
    assert dump.to_yaml([]) == "[]\n"
