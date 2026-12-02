"""Attribution statement + ACH API contracts (P4-06)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

AttributionLevel = Literal["candidate", "reasonable", "confident", "high-confidence"]


class Hypothesis(BaseModel):
    id: str = Field(min_length=1, max_length=30)
    label: str = Field(min_length=1, max_length=500)


class AttributionStatementCreate(BaseModel):
    question: str = Field(min_length=10, max_length=2000)
    subject_actor_id: UUID
    level: AttributionLevel = "candidate"
    hypotheses: list[Hypothesis] = Field(min_length=1)
    ach_matrix: dict[str, Any] | None = None
    alternatives_considered: str | None = Field(default=None, max_length=8000)
    evidence_ids: list[UUID] = Field(default_factory=list)


class LevelPatch(BaseModel):
    level: AttributionLevel
    rationale: str | None = Field(default=None, min_length=5, max_length=4000)


class AttributionStatementRow(BaseModel):
    id: UUID
    question: str
    subject_actor_id: UUID
    level: AttributionLevel
    hypotheses: list[dict[str, Any]]
    ach_matrix: dict[str, Any] | None
    alternatives_considered: str | None
    analyst_id: UUID
    evidence_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class AttributionStatementPage(BaseModel):
    total: int
    items: list[AttributionStatementRow]
