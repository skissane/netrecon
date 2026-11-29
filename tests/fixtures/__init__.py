"""Synthetic tool output for the parser tests. Documentation addresses and
made-up MACs only (see AGENTS.md)."""

from pathlib import Path

FIXTURES = Path(__file__).resolve().parent


def read_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")
