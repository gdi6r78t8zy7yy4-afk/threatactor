"""Auth request/response contracts (P1-04)."""

from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=256)


class MeResponse(BaseModel):
    auth_method: str
    user_id: str
    email: str
    role: str
    clearance_tlp: str


class ApiTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    scopes: list[str] = Field(default_factory=list, max_length=50)


class ApiTokenRow(BaseModel):
    """List view of an API token — metadata only, no secret material."""

    id: str
    name: str
    scopes: list[str]


class ApiTokenCreated(BaseModel):
    id: str
    name: str
    scopes: list[str]
    token: str  # plaintext, shown exactly once
