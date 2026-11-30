"""Response contracts for the health surface."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

DependencyState = Literal["ok", "error", "timeout"]


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str


class ReadinessResponse(BaseModel):
    """Per-dependency readiness. Deliberately status-only — never carries DSNs or error text."""

    status: Literal["ok", "unavailable"]
    checks: dict[str, DependencyState]
