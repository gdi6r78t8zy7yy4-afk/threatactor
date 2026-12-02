"""Campaign domain API contracts (P4-02)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field


class CampaignCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=4000)


class CampaignUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    is_active: bool | None = None


class CampaignRow(BaseModel):
    id: UUID
    name: str
    description: str | None
    is_active: bool
    created_by: UUID | None  # collected provenance (rule 4)
    created_at: datetime
    updated_at: datetime


class CampaignPage(BaseModel):
    total: int
    items: list[CampaignRow]


class ActorLink(BaseModel):
    id: UUID
    name: str
    note: str | None
    added_by: UUID | None
    added_at: datetime


class CampaignDetail(CampaignRow):
    actors: list[ActorLink]


class LinkCreate(BaseModel):
    actor_id: UUID
    note: str | None = Field(default=None, max_length=2000)
