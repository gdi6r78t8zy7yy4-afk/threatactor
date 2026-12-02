"""Relationship core API contracts (P4-03)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

ConfidenceTier = Literal["confirmed", "assessed", "suspected"]


class RelationshipCreate(BaseModel):
    src_type: str = Field(min_length=1, max_length=50)
    src_id: UUID
    dst_type: str = Field(min_length=1, max_length=50)
    dst_id: UUID
    edge_type: str = Field(min_length=2, max_length=100)  # registry slug
    confidence: ConfidenceTier
    rationale: str | None = Field(default=None, max_length=4000)
    asserting_party: str | None = Field(
        default=None, max_length=300
    )  # third-party claims land as claims (tier ≤ suspected)
    evidence_ids: list[UUID] = Field(default_factory=list)


class ReviewDecision(BaseModel):
    decision: Literal["accept", "reject", "suppress"]


class RelationshipRow(BaseModel):
    id: UUID
    src_type: str
    src_id: UUID
    dst_type: str
    dst_id: UUID
    edge_type: str  # slug
    edge_type_version: int  # registry version at read time (versioned-registry discipline)
    directionality: Literal["directed", "undirected"]
    confidence: ConfidenceTier
    review_state: Literal["pending", "accepted", "rejected", "suppressed"]
    reviewer_id: UUID | None
    reviewed_at: datetime | None
    created_by: str
    asserting_party: str | None
    rationale: str | None
    rule_evidence: dict[str, Any] | None = None
    evidence_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime


class RelationshipPage(BaseModel):
    total: int
    items: list[RelationshipRow]
