"""Ingestion health API contracts (P3-07)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel


class RunRow(BaseModel):
    id: UUID
    connector: str
    status: str
    trigger: str
    started_at: datetime
    finished_at: datetime | None = None
    records_ingested: int
    error_summary: str | None = None


class RunPage(BaseModel):
    total: int
    items: list[RunRow]
    connectors: list[str]  # registry names — drives admin trigger controls


class SourceRow(BaseModel):
    id: UUID
    publisher: str
    kind: str
    reliability: str | None = None  # Admiralty letter, displayed verbatim (rule 4)
    credibility: str | None = None
    url: str | None = None


class SourcePage(BaseModel):
    total: int
    items: list[SourceRow]


class TriggerResult(BaseModel):
    run_id: UUID
    connector: str
    status: str
    records_ingested: int
    error_summary: str | None = None
