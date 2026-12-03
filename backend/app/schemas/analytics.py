"""Analytics read-model API contracts (P5-03)."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel


class TimelineActor(BaseModel):
    id: str
    name: str


class CampaignTimelineItem(BaseModel):
    id: str
    name: str
    is_active: bool
    first_seen: datetime | None  # span of recorded involvement, not campaign reality claim
    last_seen: datetime | None
    actors: list[TimelineActor]


class CampaignTimelinePage(BaseModel):
    total: int
    items: list[CampaignTimelineItem]


class TargetCount(BaseModel):
    value: str
    count: int


class TargetingSummary(BaseModel):
    countries: list[TargetCount]
    sectors: list[TargetCount]


class VulnerabilityRow(BaseModel):
    id: str
    cve_id: str
    vendor: str | None
    product: str | None
    name: str
    date_added: date
    due_date: date | None
    ransomware: bool
    kev: bool  # derived from source_name — future non-KEV feeds flag correctly
    cvss_score: float | None
    epss: float | None
    epss_percentile: float | None


class VulnerabilityPage(BaseModel):
    total: int
    items: list[VulnerabilityRow]


class TopActorRow(BaseModel):
    actor_id: UUID
    name: str
    score: int  # activity dimension only — min(100, 20×obs/90d), mirrors scoring_service
    rationale: str


class TopActorsResponse(BaseModel):
    dimension: Literal["activity"]
    items: list[TopActorRow]
