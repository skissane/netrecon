import io
import json

import pytest
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client
from django.urls import reverse

from netrecon.inventory.models import SnmpCredentials

ADD = reverse("admin:inventory_snmpcredentials_add")
LIST = reverse("admin:inventory_snmpcredentials_changelist")
FORM = {"user": "netrecon", "auth_passphrase": "auth-pass-1", "priv_passphrase": "priv-pass-2"}


def change_url() -> str:
    return reverse("admin:inventory_snmpcredentials_change", args=[1])


@pytest.mark.django_db
def test_saving_always_keeps_one_row() -> None:
    SnmpCredentials(auth_passphrase="auth-pass-1", priv_passphrase="priv-pass-2").save()
    SnmpCredentials(user="other", auth_passphrase="auth-pass-3", priv_passphrase="priv-pass-4").save()
    saved = SnmpCredentials.objects.get()
    assert (saved.pk, saved.user, str(saved)) == (1, "other", "SNMPv3 user other")


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("fields", "field", "message"),
    [
        ({"user": "a b"}, "user", "The user name may only contain"),
        ({"auth_passphrase": "short"}, "auth_passphrase", "at least 8 characters"),
        ({"priv_passphrase": 'has"quote'}, "priv_passphrase", "may not contain double quotes"),
    ],
)
def test_rejects_what_setup_cant_use(fields: dict[str, str], field: str, message: str) -> None:
    credentials = SnmpCredentials(**{"auth_passphrase": "auth-pass-1", "priv_passphrase": "priv-pass-2", **fields})
    with pytest.raises(ValidationError) as error:
        credentials.full_clean()
    assert message in " ".join(error.value.message_dict[field])


@pytest.mark.django_db
def test_admin_adds_then_edits_the_one_row(admin_client: Client) -> None:
    assert admin_client.get(LIST)["Location"] == ADD
    add_page = admin_client.get(ADD).content.decode()
    assert add_page.count('type="password"') == 2
    assert "_addanother" not in add_page

    assert admin_client.post(ADD, FORM).status_code == 302
    assert admin_client.get(LIST)["Location"] == change_url()
    # A second row can't be added, only the first changed.
    assert admin_client.get(ADD)["Location"] == change_url()
    change_page = admin_client.get(change_url()).content.decode()
    assert "_addanother" not in change_page
    assert "Updated at" in change_page

    assert admin_client.post(change_url(), {**FORM, "priv_passphrase": "priv-pass-new"}).status_code == 302
    assert SnmpCredentials.objects.get().priv_passphrase == "priv-pass-new"


@pytest.mark.django_db
def test_admin_shows_why_a_passphrase_cant_be_saved(admin_client: Client) -> None:
    page = admin_client.post(ADD, {**FORM, "auth_passphrase": "short"}).content.decode()
    assert "The passphrase must be at least 8 characters." in page
    assert not SnmpCredentials.objects.exists()


@pytest.mark.django_db
def test_command_prints_the_saved_credentials() -> None:
    SnmpCredentials(user="collector", auth_passphrase="auth-pass-1", priv_passphrase="priv-pass-2").save()
    out = io.StringIO()
    call_command("snmp_credentials", stdout=out)
    assert json.loads(out.getvalue()) == {"user": "collector", "authpass": "auth-pass-1", "privpass": "priv-pass-2"}


@pytest.mark.django_db
def test_command_says_when_nothing_is_saved() -> None:
    with pytest.raises(CommandError, match="no SNMPv3 credentials saved"):
        call_command("snmp_credentials")


@pytest.mark.django_db
def test_admin_says_why_a_passphrase_with_outer_whitespace_cant_be_saved(admin_client: Client) -> None:
    # Stripping it would silently change a passphrase that agents already use.
    page = admin_client.post(ADD, {**FORM, "priv_passphrase": " priv-pass-2 "}).content.decode()
    assert "The passphrase may not start or end with whitespace." in page
    assert not SnmpCredentials.objects.exists()
