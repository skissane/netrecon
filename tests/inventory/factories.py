"""Builders for inventory rows. Documentation addresses and made-up MACs only
(see AGENTS.md)."""

import ipaddress
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from netrecon.inventory.addresses import address_scope, is_locally_administered
from netrecon.inventory.models import (
    Activity,
    AddressSighting,
    AiUsageLimit,
    AiUsageSample,
    AiUsageTarget,
    Device,
    Fact,
    Interface,
    Owner,
)

# A fixed time, so tests don't depend on the clock unless they say so.
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def make_owner(name: str = "Alice", *, kind: str = Owner.Kind.PERSON, notes: str = "") -> Owner:
    return Owner.objects.create(name=name, kind=kind, notes=notes)


def make_interface(
    mac: str = "02:00:5e:00:00:01",
    *,
    first_seen: datetime = T0,
    last_seen: datetime | None = None,
    device: Device | None = None,
    **fields: object,
) -> Interface:
    last_seen = last_seen or first_seen
    if device is None:
        device = Device.objects.create(first_seen=first_seen, last_seen=last_seen)
    fields.setdefault("locally_administered", is_locally_administered(mac))
    return Interface.objects.create(mac=mac, device=device, first_seen=first_seen, last_seen=last_seen, **fields)


def make_sighting(
    interface: Interface, address: str, *, first_seen: datetime = T0, duration: timedelta = timedelta(0)
) -> AddressSighting:
    ip = ipaddress.ip_address(address)
    return AddressSighting.objects.create(
        interface=interface,
        family=ip.version,
        address=address,
        scope=address_scope(ip),
        first_seen=first_seen,
        last_seen=first_seen + duration,
    )


def make_fact(interface: Interface, source: str, key: str, value: str, *, first_seen: datetime = T0) -> Fact:
    return Fact.objects.create(
        interface=interface, source=source, key=key, value=value, first_seen=first_seen, last_seen=first_seen
    )


def make_activity(
    device: Device,
    *,
    source: str = Activity.Source.CAST,
    subject: str = "YouTube",
    start: datetime = T0,
    end: datetime | None = None,
    data: dict[str, object] | None = None,
    source_key: str | None = None,
    attributed_to: Owner | None = None,
    attribution: str | None = None,
    attributed_by: str | None = None,
    attributed_at: datetime | None = None,
    attribution_note: dict[str, object] | None = None,
) -> Activity:
    return Activity.objects.create(
        device=device,
        source=source,
        subject=subject,
        start=start,
        end=end,
        data=dict(data) if data is not None else {},
        source_key=source_key,
        attributed_to=attributed_to,
        attribution=attribution,
        attributed_by=attributed_by,
        attributed_at=attributed_at,
        attribution_note=attribution_note,
    )


def make_ai_usage_target(
    device: Device,
    *,
    os_user: str = "alice",
    tool: str = AiUsageTarget.Tool.CLAUDE,
    enabled: bool = True,
    last_attempt_at: datetime | None = None,
    last_success_at: datetime | None = None,
    last_error: str = "",
) -> AiUsageTarget:
    return AiUsageTarget.objects.create(
        device=device,
        os_user=os_user,
        tool=tool,
        enabled=enabled,
        last_attempt_at=last_attempt_at,
        last_success_at=last_success_at,
        last_error=last_error,
    )


def make_ai_usage_sample(
    target: AiUsageTarget,
    *,
    taken_at: datetime = T0,
    cli_version: str = "2.1.300",
    email: str = "alice@example.com",
    org_id: str = "",
    org_name: str = "Example Org",
    plan: str = "pro",
    login_expires_at: datetime | None = None,
    limits: Sequence[tuple[str, str, str, float, datetime | None]] = (),
) -> AiUsageSample:
    """Create an ``AiUsageSample`` and optional ``(key, group, name, used_fraction, resets_at)`` limits."""
    sample = AiUsageSample.objects.create(
        target=target,
        taken_at=taken_at,
        cli_version=cli_version,
        email=email,
        org_id=org_id,
        org_name=org_name,
        plan=plan,
        login_expires_at=login_expires_at,
    )
    if limits:
        AiUsageLimit.objects.bulk_create(
            AiUsageLimit(
                sample=sample,
                key=key,
                group=group,
                name=name,
                used_fraction=used_fraction,
                resets_at=resets_at,
            )
            for key, group, name, used_fraction, resets_at in limits
        )
    return sample
