"""Public runtime-checkable Protocol seams for LedgerComb extensions."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ledgercomb.models import NormalizedDataset


@runtime_checkable
class SourceConnector(Protocol):
    """Fetches upstream account, transaction, and holding data into canonical models."""

    @property
    def name(self) -> str: ...

    def fetch(self) -> NormalizedDataset: ...


@runtime_checkable
class Enricher(Protocol):
    """Transforms a ``NormalizedDataset`` deterministically (rules, overlays, correlation)."""

    @property
    def name(self) -> str: ...

    def enrich(self, dataset: NormalizedDataset) -> NormalizedDataset: ...


@runtime_checkable
class LedgerSink(Protocol):
    """Writes a ``NormalizedDataset`` to a target ledger or canonical archive format."""

    @property
    def name(self) -> str: ...

    def write(self, dataset: NormalizedDataset, *, dry_run: bool = True) -> list[str]: ...


@runtime_checkable
class Notifier(Protocol):
    """Delivers allowlist-schema health status telemetry to an alert channel."""

    @property
    def name(self) -> str: ...

    def notify(self, status_payload: dict[str, object]) -> bool: ...


__all__ = [
    "Enricher",
    "LedgerSink",
    "Notifier",
    "SourceConnector",
]
