"""Pydantic request/response contracts for the actor domain (P2-03).

Vocabulary fields mirror the DB enums exactly — validation at the API boundary produces
422 `validation_error` before a bad value ever reaches Postgres enum errors.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator

MotivationStatus = Literal["confirmed", "assessed", "unknown"]
TargetKind = Literal["sector", "country", "organization"]
TierConfidence = Literal["confirmed", "assessed", "suspected"]


def _non_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("must not be blank")
    return value.strip()


class ActorCreate(BaseModel):
    name: str
    description: str | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: str) -> str:
        return _non_blank(v)


class ActorUpdate(BaseModel):
    name: str | None = None
    description: str | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: str | None) -> str | None:
        return _non_blank(v) if v is not None else None


class AliasCreate(BaseModel):
    alias: str
    source_name: str  # provenance mandatory (analytical rule 4)
    source_url: str | None = None
    note: str | None = None

    @field_validator("alias", "source_name")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        return _non_blank(v)


class ExternalIdCreate(BaseModel):
    scheme: str
    value: str
    url: str | None = None

    @field_validator("scheme", "value")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        return _non_blank(v)


class MotivationCreate(BaseModel):
    motivation: str
    status: MotivationStatus = "unknown"
    rationale: str | None = None

    @field_validator("motivation")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        return _non_blank(v)


class TargetCreate(BaseModel):
    target_kind: TargetKind
    value: str
    note: str | None = None

    @field_validator("value")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        return _non_blank(v)


class CapabilityCreate(BaseModel):
    name: str
    tier_confidence: TierConfidence = "suspected"
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    note: str | None = None

    @field_validator("name")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        return _non_blank(v)


class ActorRow(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None
    is_active: bool
    created_at: datetime
    updated_at: datetime


class AliasRow(BaseModel):
    id: UUID
    alias: str
    source_name: str
    source_url: str | None
    note: str | None
    collected_at: datetime


class ExternalIdRow(BaseModel):
    id: UUID
    scheme: str
    value: str
    url: str | None


class MotivationRow(BaseModel):
    id: UUID
    motivation: str
    status: str
    rationale: str | None


class TargetRow(BaseModel):
    id: UUID
    target_kind: str
    value: str
    note: str | None


class CapabilityRow(BaseModel):
    id: UUID
    name: str
    tier_confidence: str
    first_seen: datetime | None
    last_seen: datetime | None
    note: str | None


class ActorDetail(ActorRow):
    aliases: list[AliasRow]
    external_ids: list[ExternalIdRow]
    motivations: list[MotivationRow]
    targets: list[TargetRow]
    capabilities: list[CapabilityRow]


class ActorPage(BaseModel):
    items: list[ActorRow]
    next_cursor: str | None
