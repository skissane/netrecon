"""Tests that every model has a deliberate REST API decision (api/registry.py)."""

import pytest
from django.apps import apps
from django.db import models

from netrecon.api.registry import MODELS, SENSITIVE_FIELDS, Excluded, Exposed

EXPOSED = {label: entry for label, entry in MODELS.items() if isinstance(entry, Exposed)}


def _model_fields(label: str) -> dict[str, str]:
    """Each concrete and many-to-many field's names (``name`` and, for a
    foreign key, ``attname``) mapped to its ``name``."""
    model: type[models.Model] = apps.get_model(label)
    names = {}
    for field in [*model._meta.concrete_fields, *model._meta.many_to_many]:
        names[field.name] = field.name
        names[field.attname] = field.name
    return names


def _schema_fields(label: str, entry: Exposed) -> set[str]:
    """The schema's fields, by the model field's name where they're the model's."""
    fields = _model_fields(label)
    return {fields.get(name, name) for name in entry.schema.model_fields}


def test_every_model_is_exposed_or_excluded() -> None:
    labels = {model._meta.label for model in apps.get_models()}
    assert labels - set(MODELS) == set(), "Add these models to api/registry.py's MODELS"
    assert set(MODELS) - labels == set(), "These models in api/registry.py's MODELS don't exist"


@pytest.mark.parametrize("label", MODELS)
def test_exclusions_have_reasons(label: str) -> None:
    entry = MODELS[label]
    reasons = [entry.reason] if isinstance(entry, Excluded) else list(entry.excluded_fields.values())
    assert all(reason.strip() for reason in reasons)


@pytest.mark.parametrize("label", EXPOSED)
def test_every_field_is_exposed_or_excluded(label: str) -> None:
    entry = EXPOSED[label]
    fields = set(_model_fields(label).values())
    schema_fields = _schema_fields(label, entry)
    excluded = set(entry.excluded_fields)
    assert schema_fields - fields == entry.extra_fields, "List schema fields that aren't the model's in extra_fields"
    assert excluded - fields == set(), "Unknown exclusions"
    assert schema_fields & excluded == set(), "Both exposed and excluded"
    assert fields - schema_fields - excluded == set(), "Expose these fields or add them to excluded_fields"


@pytest.mark.parametrize("label", SENSITIVE_FIELDS)
def test_sensitive_fields_exist_and_arent_exposed(label: str) -> None:
    sensitive = SENSITIVE_FIELDS[label]
    assert sensitive - set(_model_fields(label).values()) == set(), "Unknown sensitive fields"
    entry = MODELS[label]
    if isinstance(entry, Exposed):
        assert _schema_fields(label, entry) & sensitive == set(), "Sensitive fields exposed"
