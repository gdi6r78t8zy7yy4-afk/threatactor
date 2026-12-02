"""Diamond Model + Kill Chain observation API contracts (P4-05)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

ConfidenceTier = Literal["confirmed", "assessed", "suspected"]
DiamondRole = Literal["adversary", "capability", "infrastructure", "victim"]
KcStage = Literal[
    "reconnaissance", "weaponization", "delivery", "exploitation",
    "installation", "command-and-control", "actions-on-objectives",
]
KcState = Literal["observed", "absent", "unassessable"]


class RoleLinkIn(BaseModel):
    role: DiamondRole
    entity_type: str = Field(min_length=1, max_length=50)
    entity_id: UUID


class DiamondInstanceCreate(BaseModel):
    thread_id: UUID | None = None  # new thread when omitted; inherited from previous otherwise
    previous_instance_id: UUID | None = None
    confidence: ConfidenceTier
    complexity: int = Field(ge=1, le=5)
    multi_stage: bool = False
    extension: str | None = Field(default=None, max_length=4000)
    roles: list[RoleLinkIn] = Field(min_length=1)


class DiamondInstanceRow(BaseModel):
    id: UUID
    thread_id: UUID
    previous_instance_id: UUID | None
    confidence: ConfidenceTier
    complexity: int
    multi_stage: bool
    extension: str | None
    created_by: UUID | None
    created_at: datetime
    roles: list[dict[str, Any]] = Field(default_factory=list)


class DiamondInstancePage(BaseModel):
    total: int
    items: list[DiamondInstanceRow]


class KillchainObservationCreate(BaseModel):
    subject_type: str = Field(min_length=1, max_length=50)
    subject_id: UUID
    stage: KcStage
    observation_state: KcState
    observability_note: str | None = Field(default=None, max_length=4000)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    uncertainty: str | None = Field(default=None, max_length=2000)
    defensive_intervention: str | None = Field(default=None, max_length=4000)


class KillchainObservationRow(BaseModel):
    id: UUID
    subject_type: str
    subject_id: UUID
    stage: KcStage
    observation_state: KcState
    observability_note: str | None
    first_seen: datetime | None
    last_seen: datetime | None
    uncertainty: str | None
    defensive_intervention: str | None
    created_by: UUID | None
    created_at: datetime


class KillchainObservationPage(BaseModel):
    total: int
    items: list[KillchainObservationRow]
