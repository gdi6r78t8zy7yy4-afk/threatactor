"""Report API contracts (P6-01)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

SectionKind = Literal["fact", "claim", "assessment", "hypothesis"]
ReportType = Literal["strategic", "operational", "tactical"]
TlpMarking = Literal["CLEAR", "GREEN", "AMBER", "RED"]


class ReportSection(BaseModel):
    heading: str = Field(min_length=1, max_length=200)
    kind: SectionKind  # mandatory vocabulary — readers never guess what they're getting
    text: str = Field(min_length=1)


class ReportCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    report_type: ReportType
    tlp: TlpMarking
    sections: list[ReportSection] = Field(default_factory=list)  # drafts may be scaffolds


class ReportRow(BaseModel):
    id: UUID
    title: str
    report_type: str
    tlp: str
    status: str
    sections: list[ReportSection]
    created_by: UUID | None
    published_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ReportPage(BaseModel):
    total: int
    items: list[ReportRow]
