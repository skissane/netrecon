"""Tests for REST API tokens (core/api_tokens.py), their api_token command and
their admin."""

import io
from datetime import datetime, timedelta

import jwt
import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from netrecon.core import api_tokens, jwt_auth
from netrecon.core.models import APIToken

LIST_URL = reverse("admin:core_apitoken_changelist")
CREATE_URL = reverse("admin:core_apitoken_create")

pytestmark = pytest.mark.django_db


@pytest.fixture
def user() -> User:
    return User.objects.create_superuser("netadmin")


def _in(days: float) -> datetime:
    return timezone.now() + timedelta(days=days)


def _create(user: User, scope: str = "read", *, name: str = "test", days: float = 30) -> tuple[APIToken, str]:
    return api_tokens.create_token(user, name, scope=scope, expires_at=_in(days))


def _call(*args: str) -> tuple[str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    call_command("api_token", *args, stdout=stdout, stderr=stderr)
    return stdout.getvalue(), stderr.getvalue()


def test_claims(user: User) -> None:
    row, token = _create(user)
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims == {
        "iss": "netrecon",
        "aud": "netrecon-api",
        "sub": str(user.pk),
        "jti": row.jti,
        "scope": "read",
        "iat": int(row.created_at.timestamp()),
        "exp": int(row.expires_at.timestamp()),
    }
    assert jwt.get_unverified_header(token)["kid"] == jwt_auth.signing_key()[1]
    assert str(row) == "test (netadmin)"


def test_unknown_scope(user: User) -> None:
    with pytest.raises(ValueError, match="unknown scope: admin"):
        _create(user, "admin")
    assert not APIToken.objects.exists()


@pytest.mark.parametrize(
    ("scope", "method", "problem"),
    [
        ("read", "GET", None),
        ("read", "HEAD", None),
        ("read", "POST", "scope read does not allow POST"),
        ("read-write", "GET", None),
        ("read-write", "DELETE", None),
    ],
)
def test_scope(user: User, scope: str, method: str, problem: str | None) -> None:
    row, token = _create(user, scope)
    assert api_tokens.token_problem(token, method) == (row if problem is None else None, problem)


def test_scope_is_the_rows(user: User) -> None:
    _, token = _create(user, "read-write")
    APIToken.objects.update(scope="read")
    assert api_tokens.token_problem(token, "POST") == (None, "scope read does not allow POST")


def test_invalid_jwt(user: User) -> None:
    assert api_tokens.token_problem("not-a-jwt", "GET") == (None, "Not enough segments")
    _, token = _create(user, days=-1)
    assert api_tokens.token_problem(token, "GET") == (None, "Signature has expired")


@pytest.mark.parametrize(
    ("claim", "value", "problem"),
    [("aud", "netrecon-web", "Audience doesn't match"), ("iss", "lifetracker", "Invalid issuer")],
)
def test_jwt_for_something_else(user: User, claim: str, value: str, problem: str) -> None:
    _, token = _create(user)
    claims = jwt.decode(token, options={"verify_signature": False})
    other = jwt.encode({**claims, claim: value}, jwt_auth.signing_key()[0], algorithm="EdDSA")
    assert api_tokens.token_problem(other, "GET") == (None, problem)


def test_unknown_jti(user: User) -> None:
    row, token = _create(user)
    row.delete()
    assert api_tokens.token_problem(token, "GET") == (None, "unknown token")


def test_revoked(user: User) -> None:
    row, token = _create(user)
    assert api_tokens.revoke(row)
    assert row.revoked_at is not None
    assert api_tokens.token_problem(token, "GET") == (None, "revoked")
    assert not api_tokens.revoke(row)


def test_another_users_row(user: User) -> None:
    _, token = _create(user)
    APIToken.objects.update(user=User.objects.create_superuser("other"))
    assert api_tokens.token_problem(token, "GET") == (None, "issued for another user")


@pytest.mark.parametrize("field", ["is_active", "is_superuser"])
def test_user_no_longer_an_active_superuser(user: User, field: str) -> None:
    _, token = _create(user)
    User.objects.update(**{field: False})
    assert api_tokens.token_problem(token, "GET") == (None, "user is not an active superuser")


def test_command_create(user: User) -> None:
    stdout, stderr = _call("create", "--name", "laptop")
    row = APIToken.objects.get()
    assert (row.name, row.user, row.scope) == ("laptop", user, "read")
    assert abs(row.expires_at - _in(365)) < timedelta(minutes=1)
    assert stderr == f"Created token {row.pk} (read), expires {row.expires_at:%Y-%m-%d}\n"
    assert api_tokens.token_problem(stdout.strip(), "GET") == (row, None)


def test_command_create_options() -> None:
    other = User.objects.create_superuser("other")
    _call("create", "--user", "other", "--name", "sync", "--scope", "read-write", "--days", "7")
    row = APIToken.objects.get()
    assert (row.user, row.scope) == (other, "read-write")
    assert abs(row.expires_at - _in(7)) < timedelta(minutes=1)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--user", "nobody"], "no such user: nobody"),
        (["--user", "plain"], "not an active superuser: plain"),
        (["--days", "0"], "--days must be from 1 to 3650"),
        (["--days", "999999999"], "--days must be from 1 to 3650"),
    ],
)
def test_command_create_errors(user: User, args: list[str], message: str) -> None:
    User.objects.create_user("plain")
    with pytest.raises(CommandError, match=message):
        _call("create", "--name", "x", *args)
    assert not APIToken.objects.exists()


def test_command_list_and_revoke(user: User) -> None:
    revoked, _ = _create(user, name="phone")
    expired, _ = _create(user, name="old", days=-1)
    live, _ = _create(user, "read-write", name="live")
    assert _call("revoke", str(revoked.pk))[0] == f"Revoked token {revoked.pk}\n"
    revoked.refresh_from_db()
    assert _call("list")[0].splitlines() == [
        f"{live.pk}\tnetadmin\tread-write\texpires {live.expires_at:%Y-%m-%d}\tlive",
        f"{expired.pk}\tnetadmin\tread\texpired {expired.expires_at:%Y-%m-%d}\told",
        f"{revoked.pk}\tnetadmin\tread\trevoked {revoked.revoked_at:%Y-%m-%d}\tphone",
    ]
    with pytest.raises(CommandError, match=f"already revoked: {revoked.pk}"):
        _call("revoke", str(revoked.pk))
    with pytest.raises(CommandError, match="no such token: 999"):
        _call("revoke", "999")


def test_admin_list_and_revoke(client: Client, user: User) -> None:
    client.force_login(user)
    row, _ = _create(user, name="laptop")
    page = client.get(LIST_URL).content.decode()
    assert "laptop" in page
    assert CREATE_URL in page
    assert row.jti not in page
    assert reverse("admin:core_apitoken_add") not in page
    response = client.post(LIST_URL, {"action": "revoke_selected", "_selected_action": [row.pk]}, follow=True)
    assert "Revoked 1 token." in response.content.decode()
    row.refresh_from_db()
    assert row.revoked_at is not None


def test_admin_is_for_superusers(client: Client) -> None:
    client.force_login(User.objects.create_user("staff", is_staff=True))
    assert client.get(LIST_URL).status_code == 403
    assert client.get(CREATE_URL).status_code == 403
    assert client.post(CREATE_URL, {"name": "x", "scope": "read", "days": 1}).status_code == 403
    assert not APIToken.objects.exists()


def test_admin_create(client: Client, user: User) -> None:
    client.force_login(user)
    assert 'value="365"' in client.get(CREATE_URL).content.decode()
    response = client.post(CREATE_URL, {"name": "phone", "scope": "read-write", "days": 7})
    assert "no-store" in response.headers["Cache-Control"]
    row = APIToken.objects.get()
    assert (row.name, row.user, row.scope) == ("phone", user, "read-write")
    assert abs(row.expires_at - _in(7)) < timedelta(minutes=1)
    token = response.context["token"]
    assert token in response.content.decode()
    assert api_tokens.token_problem(token, "POST") == (row, None)


def test_admin_create_invalid(client: Client, user: User) -> None:
    client.force_login(user)
    response = client.post(CREATE_URL, {"name": "", "scope": "admin", "days": 0})
    assert response.status_code == 200
    assert set(response.context["form"].errors) == {"name", "scope", "days"}
    assert not APIToken.objects.exists()
