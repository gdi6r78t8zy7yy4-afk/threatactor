"""Weight-set + threat-score API contracts (P4-07)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class WeightSetCreate(BaseModel):
    weights: dict[str, float]
    activate: bool = False


class WeightSetRow(BaseModel):
    id: UUID
    version: int
    weights: dict[str, Any]
    is_active: bool
    created_by: UUID | None
    created_at: datetime


class WeightSetPage(BaseModel):
    total: int
    items: list[WeightSetRow]


class DimensionScore(BaseModel):
    name: str
    score: int | None  # null = honestly unassessable, never a fabricated zero
    rationale: str


class ThreatScoreResponse(BaseModel):
    actor_id: UUID
    weights_version: int
    weights: dict[str, Any] = Field(default_factory=dict)
    dimensions: list[DimensionScore]
