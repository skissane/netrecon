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

from netrecon.core import api as core_api
from netrecon.inventory import api_records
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
    "core.Jurisdiction": Exposed(core_api.JurisdictionOut),
    "core.PublishedApp": Exposed(
        core_api.PublishedAppOut,
        excluded_fields={
            "id": "Nothing refers to it.",
            "allowed_emails": "Exposed as a list, emails.",
            "enabled": "Only enabled apps are listed.",
        },
        extra_fields=frozenset({"emails", "service_tokens", "service_token_paths"}),
    ),
    "core.PublishedAppPath": Exposed(
        core_api.TokenPathOut,
        excluded_fields={"id": "Nothing refers to it.", "app": "Nested in its published app."},
        extra_fields=frozenset({"tokens"}),
    ),
    "core.PublishedAppToken": Excluded("Exposed as its app's service_tokens and service_token_paths."),
    "core.School": Exposed(core_api.SchoolOut),
    "core.SchoolTerm": Exposed(core_api.SchoolTermOut),
    "inventory.Activity": Exposed(
        api_records.ActivityOut,
        excluded_fields={
            "subject": "Private viewing or application history.",
            "data": "May include window titles and URLs.",
            "source_key": "Private source identifier.",
            "attribution_note": "Private evidence about people.",
        },
    ),
    "inventory.ActivityWatchTarget": Exposed(
        api_records.ActivityWatchTargetOut,
        excluded_fields={
            "api_key": "Collector credential.",
            "os_user": "Local account identity.",
            "ssh_user": "SSH login name.",
            "last_error": "Diagnostics can contain credentials.",
        },
    ),
    "inventory.AdbRequest": Excluded(_COLLECTOR_STATE),
    "inventory.AdbTarget": Exposed(
        api_records.AdbTargetOut,
        excluded_fields={"serial": "Unique hardware identifier.", "last_error": "Diagnostics can contain credentials."},
    ),
    "inventory.AddressSighting": Exposed(
        AddressOut, excluded_fields={"id": "Nothing refers to it.", "interface": "Nested in its interface."}
    ),
    "inventory.AiUsageLimit": Exposed(api_records.AiUsageLimitOut),
    "inventory.AiUsageLimitPreference": Excluded("Only how the AI usage page looks."),
    "inventory.AiUsageSample": Exposed(
        api_records.AiUsageSampleOut,
        excluded_fields={
            "email": "Account identity.",
            "org_id": "Organisation identity.",
            "org_name": "Organisation identity.",
            "plan": "Private subscription details.",
            "login_expires_at": "Login metadata.",
        },
    ),
    "inventory.AiUsageTarget": Exposed(
        api_records.AiUsageTargetOut,
        excluded_fields={"os_user": "SSH login name.", "last_error": "Diagnostics can contain credentials."},
    ),
    "inventory.CastStatus": Exposed(
        api_records.CastStatusOut,
        excluded_fields={
            "content_id": "May contain signed URLs.",
            "title": "Private media history.",
            "subtitle": "Private media history.",
            "last_error": "Diagnostics can contain credentials.",
        },
    ),
    "inventory.CollectorHeartbeat": Excluded(_COLLECTOR_STATE),
    "inventory.Device": Exposed(DeviceOut, extra_fields=frozenset({"online", "is_host", "addresses", "interfaces"})),
    "inventory.Event": Exposed(api_records.EventOut, excluded_fields={"detail": "May include collector exceptions."}),
    "inventory.Fact": Exposed(
        api_records.FactOut, excluded_fields={"value": "Unstructured device replies may contain secrets."}
    ),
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
            "usual_people": "Private household relationships.",
        },
    ),
    "inventory.ScanRequest": Exposed(
        api_records.ScanRequestOut,
        excluded_fields={
            "requested_by": "Admin identity.",
            "result_summary": "Can include raw errors.",
            "target": "Private scan input.",
        },
    ),
    "inventory.ScanRun": Exposed(
        api_records.ScanRunOut,
        excluded_fields={
            "raw_output": "Raw scanner replies can contain secrets.",
            "error": "Scanner diagnostics may include credentials.",
        },
    ),
    "inventory.SourceSchedule": Excluded(_COLLECTOR_STATE),
    "inventory.UpdateCheckState": Exposed(
        api_records.UpdateCheckStateOut, excluded_fields={"last_error": "Diagnostics can contain credentials."}
    ),
    "inventory.UpgradeRun": Exposed(api_records.UpgradeRunOut),
}

# Fields that must never be in a schema, whatever their model's entry says.
SENSITIVE_FIELDS: Mapping[str, frozenset[str]] = {
    "auth.User": frozenset({"password"}),
    "sessions.Session": frozenset({"session_key", "session_data"}),
    "core.APIToken": frozenset({"jti"}),
    "inventory.ActivityWatchTarget": frozenset({"api_key", "last_error"}),
    "inventory.Activity": frozenset({"data", "attribution_note"}),
    "inventory.CastStatus": frozenset({"content_id", "last_error"}),
    "inventory.ScanRun": frozenset({"raw_output", "error"}),
    "inventory.ScanRequest": frozenset({"result_summary"}),
    "inventory.Event": frozenset({"detail"}),
    "inventory.Fact": frozenset({"value"}),
    "inventory.AdbTarget": frozenset({"last_error"}),
    "inventory.AiUsageTarget": frozenset({"last_error"}),
    "inventory.UpdateCheckState": frozenset({"last_error"}),
    "inventory.AdbRequest": frozenset({"code"}),
}
