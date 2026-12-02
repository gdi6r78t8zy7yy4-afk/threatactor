"""TechniqueMapping API contracts (P4-01)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class TechniqueMappingCreate(BaseModel):
    technique_id: str = Field(min_length=5, max_length=12, pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")
    tactic: str = Field(min_length=1, max_length=200)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    evidence_ids: list[UUID] = Field(default_factory=list)


class TechniqueMappingRow(BaseModel):
    id: UUID
    actor_id: UUID
    technique_id: str
    technique_name: str  # snapshot at mapping time (rule: history stays interpretable)
    matrix: str
    tactic: str
    inference_basis: Literal["analyst", "source-asserted", "rule-derived"]
    author_id: UUID | None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    stale: bool  # current catalog row is deprecated — flagged on read, never rewritten
    evidence_ids: list[UUID] = Field(default_factory=list)


class TechniqueMappingPage(BaseModel):
    total: int
    items: list[TechniqueMappingRow]


class MatrixCell(BaseModel):
    technique_id: str
    technique_name: str
    channels: list[str]  # sorted subset of {observed, inferred} — provenance, not confidence
    mapping_count: int
    deprecated: bool


class MatrixTactic(BaseModel):
    tactic: str
    techniques: list[MatrixCell]


class AttackMatrixResponse(BaseModel):
    actor_id: UUID
    tactics: list[MatrixTactic]
