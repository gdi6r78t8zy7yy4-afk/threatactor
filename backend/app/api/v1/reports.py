"""Report lifecycle API (P6-01). Reads open to every role; writes are analyst/admin, audited.

Status transitions (publish/redraft) are POST actions on the resource — they change what may
be distributed, so each records the report's TLP verbatim in audit details. CSRF enforced on
mutations after authentication so unauthenticated callers get 401 before any token check.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_engine, require_csrf, require_roles
from app.schemas.reports import ReportCreate, ReportPage, ReportRow
from app.services import auth_service, report_service

router = APIRouter(prefix="/reports", tags=["reports"])

_READERS = ("reader", "analyst", "admin")
_WRITERS = ("analyst", "admin")


def _request_id(request: Request) -> str | None:
    rid: object = request.scope.get("request_id")
    return str(rid) if rid is not None else None


async def _audit(request: Request, engine: AsyncEngine, action: str, principal: dict[str, Any],
                 report: dict[str, Any]) -> None:
    await auth_service.audit(
        engine, action, actor_user_id=principal["user_id"], target_type="report",
        target_id=str(report["id"]),
        details={"tlp": report["tlp"], "status": report["status"]},  # TLP verbatim at transition
        request_id=_request_id(request),
    )


@router.get("", response_model=ReportPage)
async def list_reports(
    report_type: str | None = Query(default=None, pattern="^(strategic|operational|tactical)$"),
    status_filter: str | None = Query(default=None, alias="status", pattern="^(draft|published)$"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ReportPage:
    page = await report_service.list_reports(
        engine, report_type=report_type, status=status_filter, limit=limit, offset=offset
    )
    return ReportPage.model_validate(page)


@router.post("", response_model=ReportRow, status_code=status.HTTP_201_CREATED)
async def create_report(
    body: ReportCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> ReportRow:
    report = await report_service.create(
        engine, title=body.title, report_type=body.report_type, tlp=body.tlp,
        sections=[s.model_dump(mode="json") for s in body.sections],
        created_by=principal["user_id"],
    )
    await _audit(request, engine, "report.created", principal, report)
    return ReportRow.model_validate(report)


@router.get("/{report_id}", response_model=ReportRow)
async def get_report(
    report_id: UUID,
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> ReportRow:
    return ReportRow.model_validate(await report_service.get(engine, report_id))


@router.put("/{report_id}", response_model=ReportRow)
async def update_report(
    report_id: UUID,
    body: ReportCreate,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> ReportRow:
    report = await report_service.update(
        engine, report_id, title=body.title, report_type=body.report_type, tlp=body.tlp,
        sections=[s.model_dump(mode="json") for s in body.sections],
    )
    await _audit(request, engine, "report.updated", principal, report)
    return ReportRow.model_validate(report)


_EXPORT_MEDIA: dict[str, str] = {
    "md": "text/markdown; charset=utf-8",
    "json": "application/json",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
}


@router.get("/{report_id}/export")
async def export_report(
    report_id: UUID,
    fmt: Annotated[Literal["md", "json", "docx", "pdf"], Query(alias="format")],
    _principal: dict[str, Any] = Depends(require_roles(*_READERS)),
    engine: AsyncEngine = Depends(get_engine),
) -> Response:
    if fmt in ("docx", "pdf"):  # binary formats share the published-only + TLP gate (P6-05)
        content = await report_service.export_binary(engine, report_id, fmt=fmt)
    else:
        content = (await report_service.export(engine, report_id, fmt=fmt)).encode("utf-8")
    return Response(content=content, media_type=_EXPORT_MEDIA[fmt])


@router.post("/{report_id}/publish", response_model=ReportRow)
async def publish_report(
    report_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> ReportRow:
    report = await report_service.publish(engine, report_id)
    await _audit(request, engine, "report.published", principal, report)
    return ReportRow.model_validate(report)


@router.post("/{report_id}/redraft", response_model=ReportRow)
async def redraft_report(
    report_id: UUID,
    request: Request,
    principal: dict[str, Any] = Depends(require_roles(*_WRITERS)),
    _csrf: None = Depends(require_csrf),
    engine: AsyncEngine = Depends(get_engine),
) -> ReportRow:
    report = await report_service.redraft(
        engine, report_id, actor_user_id=principal["user_id"], is_admin=principal["role"] == "admin"
    )
    await _audit(request, engine, "report.redrafted", principal, report)
    return ReportRow.model_validate(report)
