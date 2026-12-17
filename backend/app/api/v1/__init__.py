"""v1 API router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.actors import router as actors_router
from app.api.v1.analytics import router as analytics_router
from app.api.v1.api_tokens import router as api_tokens_router
from app.api.v1.assessments import router as assessments_router
from app.api.v1.assessments import scopes_router as protected_scopes_router
from app.api.v1.attribution import router as attribution_router
from app.api.v1.auth import router as auth_router
from app.api.v1.campaigns import router as campaigns_router
from app.api.v1.correlation_rules import router as correlation_rules_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.diamond import router as diamond_router
from app.api.v1.entity_merges import merges_router
from app.api.v1.entity_merges import router as entity_candidates_router
from app.api.v1.graph import router as graph_router
from app.api.v1.health import router as health_router
from app.api.v1.ops import router as ops_router
from app.api.v1.relationships import router as relationships_router
from app.api.v1.reports import router as reports_router
from app.api.v1.runs import router as runs_router
from app.api.v1.runs import sources_router as sources_api_router
from app.api.v1.scoring import router as scoring_router
from app.api.v1.techniques import router as techniques_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(ops_router)
api_router.include_router(auth_router)
api_router.include_router(api_tokens_router)
api_router.include_router(actors_router)
api_router.include_router(assessments_router)
api_router.include_router(protected_scopes_router)
api_router.include_router(entity_candidates_router)
api_router.include_router(merges_router)
api_router.include_router(runs_router)
api_router.include_router(sources_api_router)
api_router.include_router(reports_router)
api_router.include_router(techniques_router)
api_router.include_router(campaigns_router)
api_router.include_router(attribution_router)
api_router.include_router(analytics_router)
api_router.include_router(diamond_router)
api_router.include_router(correlation_rules_router)
api_router.include_router(dashboard_router)
api_router.include_router(graph_router)
api_router.include_router(relationships_router)
api_router.include_router(scoring_router)
