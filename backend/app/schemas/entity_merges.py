"""Entity resolution API contracts (P3-06)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class ActorRef(BaseModel):
    id: UUID
    name: str


class CandidateEvidence(BaseModel):
    rule: str
    detail: str
    score: float


class EntityCandidateRow(BaseModel):
    id: UUID
    actor_a: ActorRef
    actor_b: ActorRef
    evidence: list[CandidateEvidence]
    score: float
    status: str
    decision_note: str | None = None
    decided_at: datetime | None = None
    created_at: datetime


class CandidatePage(BaseModel):
    total: int
    items: list[EntityCandidateRow]


class ScanResult(BaseModel):
    pairs_found: int


class DenyBody(BaseModel):
    reason: str | None = Field(default=None, min_length=1, max_length=500)


class MergeRow(BaseModel):
    id: UUID
    candidate_id: UUID | None = None
    winner_id: UUID | None = None
    loser_id: UUID
    loser_archived: bool | None = None
    loser_restored: bool | None = None
    merge_data: dict[str, Any] | None = None
    created_at: datetime | None = None
    reverted_at: datetime | str | None = None
