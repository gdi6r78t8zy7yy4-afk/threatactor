"""Pydantic contracts for assessment lineage + protected scopes (P2-04).

Supersession rule lives here at the boundary: a superseding assessment must carry a non-blank
override_reason — the DB CHECK is the backstop, pydantic gives the 422 envelope.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, field_validator, model_validator

IcConfidence = Literal[
    "confirmed", "almost_certain", "highly_likely", "probable", "possibly", "unlikely"
]
TargetKind = Literal["sector", "country", "organization"]


class EvidenceRef(BaseModel):
    """Evidence reference inside an assessment response — TLP travels with it (rule 5)."""

    id: UUID
    summary: str
    tlp_marking: str


class AssessmentCreate(BaseModel):
    statement: str
    rationale: str
    confidence: IcConfidence
    evidence_ids: list[UUID] = []
    supersedes_id: UUID | None = None
    override_reason: str | None = None

    @field_validator("statement", "rationale")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v.strip()

    @model_validator(mode="after")
    def _supersede_needs_reason(self) -> AssessmentCreate:
        if self.supersedes_id is not None and not (self.override_reason or "").strip():
            raise ValueError("override_reason is required when superseding an assessment")
        return self


class AssessmentRow(BaseModel):
    id: UUID
    actor_id: UUID
    statement: str
    rationale: str
    confidence: str
    assessor_type: str
    author_id: UUID | None
    author_email: str | None
    supersedes_id: UUID | None
    override_reason: str | None
    weights_version: int | None
    created_at: datetime
    evidence: list[EvidenceRef]


class AssessmentPage(BaseModel):
    items: list[AssessmentRow]


class ProtectedScopeCreate(BaseModel):
    kind: TargetKind
    value: str
    note: str | None = None

    @field_validator("value")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v.strip()


class ProtectedScopeRow(BaseModel):
    id: UUID
    kind: str
    value: str
    note: str | None
    created_at: datetime
