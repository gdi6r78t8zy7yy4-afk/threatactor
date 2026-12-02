"""Connector registry (P3-07): name → factory for admin-triggered runs.

The registry is the single place that knows how to construct every schedulable connector with
production defaults. Connectors whose required operator config is absent are NOT silently
skipped — their factory raises ConnectorNotConfiguredError so the API surfaces an explicit 409
instead of a fake success. TAXII is deliberately absent: it is a client foundation (ADR in
P3-05) with no collect() semantics, not a scheduled connector.

MISP config is read env-first (same convention as core.config readers) so CI needs no .env.
"""

from __future__ import annotations

import os
from collections.abc import Callable

from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector
from app.connectors.cisa_advisories import CisaAdvisoriesConnector
from app.connectors.cisa_kev import CisaKevConnector
from app.connectors.epss import EpssConnector
from app.connectors.misp import MispConnector
from app.connectors.mitre_attack import MitreAttackConnector
from app.connectors.nvd import NvdConnector


class ConnectorNotConfiguredError(Exception):
    """Required operator configuration missing for this connector (surfaced as HTTP 409)."""


def _misp_factory(engine: AsyncEngine) -> BaseConnector:
    url = os.environ.get("MISP_URL")
    api_key = os.environ.get("MISP_API_KEY")
    if not url or not api_key:
        raise ConnectorNotConfiguredError(
            "MISP requires MISP_URL and MISP_API_KEY to be configured."
        )
    return MispConnector(engine, url=url, api_key=api_key)


REGISTRY: dict[str, Callable[[AsyncEngine], BaseConnector]] = {
    "mitre_attack": MitreAttackConnector,
    "cisa_kev": CisaKevConnector,
    "cisa_advisories": CisaAdvisoriesConnector,
    "nvd": NvdConnector,
    "epss": EpssConnector,
    "misp": _misp_factory,
}


def available_names() -> list[str]:
    return sorted(REGISTRY)
