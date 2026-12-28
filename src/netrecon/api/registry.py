"""What the REST API exposes of each model, decided model by model.

Every concrete model, Django's own included, is in ``MODELS``: either
``Exposed``, with its read schema and the fields that schema leaves out (each
with why), or ``Excluded``, with why. ``SENSITIVE_FIELDS`` names fields no
schema may ever include. ``tests/api/test_registry.py`` fails on a model or
field that's in neither (or in both), and on an exposed sensitive field, so a
new model or field needs a deliberate API decision in the PR that adds it.

A schema's field matches a model field by its name, or for a foreign key also
its ``attname`` (``owner_id``).
"""

import dataclasses
from collections.abc import Mapping

from ninja import Schema

from netrecon.core.api import PublishedAppOut, TokenPathOut
from netrecon.inventory.api import AddressOut, DeviceOut, InterfaceOut, OwnerOut


@dataclasses.dataclass(frozen=True)
class Exposed:
    schema: type[Schema]
    # Model fields the schema leaves out, each with why.
    excluded_fields: Mapping[str, str] = dataclasses.field(default_factory=dict)
    # Schema fields that aren't the model's own: computed, or nested rows of another model.
    extra_fields: frozenset[str] = frozenset()


@dataclasses.dataclass(frozen=True)
class Excluded:
    reason: str


_NOT_YET = "Not exposed yet; the API is starting with a narrow slice (issue #186)."
_DJANGO_INTERNAL = "Django's own bookkeeping, not the app's data."
_COLLECTOR_STATE = "The collector's own bookkeeping, not data about the network."

MODELS: Mapping[str, Exposed | Excluded] = {
    "admin.LogEntry": Excluded(_DJANGO_INTERNAL),
    "auth.Permission": Excluded(_DJANGO_INTERNAL),
    "auth.Group": Excluded(_DJANGO_INTERNAL),
    "auth.User": Excluded("Accounts are managed in the admin only."),
    "contenttypes.ContentType": Excluded(_DJANGO_INTERNAL),
    "sessions.Session": Excluded("Session data is a credential."),
    "core.APIToken": Excluded("Tokens are managed with the api_token command and the admin only."),
    "core.Jurisdiction": Excluded(_NOT_YET),
    "core.PublishedApp": Exposed(
        PublishedAppOut,
        excluded_fields={
            "id": "Nothing refers to it.",
            "allowed_emails": "Exposed as a list, emails.",
            "enabled": "Only enabled apps are listed.",
        },
        extra_fields=frozenset({"emails", "service_tokens", "service_token_paths"}),
    ),
    "core.PublishedAppPath": Exposed(
        TokenPathOut,
        excluded_fields={"id": "Nothing refers to it.", "app": "Nested in its published app."},
        extra_fields=frozenset({"tokens"}),
    ),
    "core.PublishedAppToken": Excluded("Exposed as its app's service_tokens and service_token_paths."),
    "core.School": Excluded(_NOT_YET),
    "core.SchoolTerm": Excluded(_NOT_YET),
    "inventory.Activity": Excluded(_NOT_YET),
    "inventory.ActivityWatchTarget": Excluded(_NOT_YET),
    "inventory.AdbRequest": Excluded(_COLLECTOR_STATE),
    "inventory.AdbTarget": Excluded(_NOT_YET),
    "inventory.AddressSighting": Exposed(
        AddressOut, excluded_fields={"id": "Nothing refers to it.", "interface": "Nested in its interface."}
    ),
    "inventory.AiUsageLimit": Excluded(_NOT_YET),
    "inventory.AiUsageLimitPreference": Excluded("Only how the AI usage page looks."),
    "inventory.AiUsageSample": Excluded(_NOT_YET),
    "inventory.AiUsageTarget": Excluded(_NOT_YET),
    "inventory.CastStatus": Excluded(_NOT_YET),
    "inventory.CollectorHeartbeat": Excluded(_COLLECTOR_STATE),
    "inventory.Device": Exposed(DeviceOut, extra_fields=frozenset({"online", "is_host", "addresses", "interfaces"})),
    "inventory.Event": Excluded(_NOT_YET),
    "inventory.Fact": Excluded(_NOT_YET),
    "inventory.FingerbankCache": Excluded(_COLLECTOR_STATE),
    "inventory.FingerbankState": Excluded(_COLLECTOR_STATE),
    "inventory.Interface": Exposed(
        InterfaceOut,
        excluded_fields={"device": "Nested in its device."},
        extra_fields=frozenset({"addresses"}),
    ),
    "inventory.MergeDismissal": Excluded("Only which merge suggestions the admin hides."),
    "inventory.Owner": Exposed(
        OwnerOut,
        excluded_fields={
            "notes": "About a person rather than their devices.",
            "school": "About a person rather than their devices.",
            "usual_people": _NOT_YET,
        },
    ),
    "inventory.ScanRequest": Excluded(_NOT_YET),
    "inventory.ScanRun": Excluded(_NOT_YET),
    "inventory.SourceSchedule": Excluded(_COLLECTOR_STATE),
    "inventory.UpdateCheckState": Excluded(_NOT_YET),
    "inventory.UpgradeRun": Excluded(_NOT_YET),
}

# Fields that must never be in a schema, whatever their model's entry says.
SENSITIVE_FIELDS: Mapping[str, frozenset[str]] = {
    "auth.User": frozenset({"password"}),
    "sessions.Session": frozenset({"session_key", "session_data"}),
    "core.APIToken": frozenset({"jti"}),
    "inventory.ActivityWatchTarget": frozenset({"api_key"}),
    "inventory.AdbRequest": frozenset({"code"}),
}
