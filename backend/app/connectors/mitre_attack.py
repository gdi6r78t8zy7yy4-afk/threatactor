"""MITRE ATT&CK Enterprise STIX connector (P3-02), pinned to release tag ATT&CK-v20.0.

Normalises attack-pattern → attack_technique and malware/tool → attack_software catalog rows.
Upserts on the natural id (T####/S####) and only rewrites a row when content actually changed,
so scheduled re-runs are idempotent. Relationships are deliberately NOT stored here — technique
mappings with evidence granularity land in Phase 4.

The bundle is ~50MB: this connector overrides FetchPolicy with a larger byte cap (still bounded)
and the maximum allowed timeout.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector, FetchPolicy

SOURCE_NAME = "mitre-attack"
# Pinned release tag (ampersand percent-encoded for URL safety). Bump deliberately with an ADR.
ATTACK_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v20.0/"
    "enterprise-attack/enterprise-attack.json"
)

_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_SOFTWARE_RE = re.compile(r"^S\d{4}$")


@dataclass(frozen=True)
class TechniqueRecord:
    technique_id: str
    name: str
    description: str | None
    version: str | None
    deprecated: bool
    tactics: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SoftwareRecord:
    software_id: str
    name: str
    stix_type: str  # 'malware' | 'tool'
    version: str | None
    deprecated: bool
    is_family: bool


def _mitre_external_id(obj: dict, pattern: re.Pattern[str]) -> str | None:  # type: ignore[type-arg]
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == SOURCE_NAME:
            eid = str(ref.get("external_id", ""))
            if pattern.match(eid):
                return eid
    return None


def parse_attack_bundle(
    bundle: dict,  # type: ignore[type-arg]
) -> tuple[list[TechniqueRecord], list[SoftwareRecord]]:
    techniques: list[TechniqueRecord] = []
    software: list[SoftwareRecord] = []
    for obj in bundle.get("objects", []):
        otype = obj.get("type")
        if otype == "attack-pattern":
            tid = _mitre_external_id(obj, _TECH_RE)
            if tid is None:
                continue
            techniques.append(
                TechniqueRecord(
                    technique_id=tid,
                    name=obj.get("name", ""),
                    description=obj.get("description"),
                    version=obj.get("x_mitre_version"),
                    deprecated=bool(obj.get("x_mitre_deprecated", False)),
                    tactics=[p.get("phase_name", "") for p in obj.get("kill_chain_phases", [])],
                    platforms=list(obj.get("x_mitre_platforms", [])),
                )
            )
        elif otype in ("malware", "tool"):
            sid = _mitre_external_id(obj, _SOFTWARE_RE)
            if sid is None:
                continue
            software.append(
                SoftwareRecord(
                    software_id=sid,
                    name=obj.get("name", ""),
                    stix_type=otype,
                    version=obj.get("x_mitre_version"),
                    deprecated=bool(obj.get("x_mitre_deprecated", False)),
                    is_family=bool(obj.get("is_family", False)),
                )
            )
    return techniques, software


class MitreAttackConnector(BaseConnector):
    name = "mitre-attack"

    def __init__(
        self,
        engine: AsyncEngine,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        url: str = ATTACK_ENTERPRISE_URL,
    ) -> None:
        super().__init__(
            policy or FetchPolicy(timeout_seconds=30.0, max_bytes=128 * 1024 * 1024), transport
        )
        self._engine = engine
        self.url = url

    async def collect(self) -> int:
        raw = await self.fetch(self.url)
        bundle = json.loads(raw)
        techniques, software = parse_attack_bundle(bundle)
        collected_at = datetime.now(UTC)
        async with self._engine.begin() as conn:
            for t in techniques:
                await conn.execute(_TECH_UPSERT, {
                    "technique_id": t.technique_id,
                    "name": t.name,
                    "description": t.description,
                    "stix_version": t.version,
                    "deprecated": t.deprecated,
                    "tactics": t.tactics,
                    "platforms": t.platforms,
                    "source_name": SOURCE_NAME,
                    "collected_at": collected_at,
                })
            for s in software:
                await conn.execute(_SOFT_UPSERT, {
                    "software_id": s.software_id, "name": s.name, "stix_type": s.stix_type,
                    "stix_version": s.version, "deprecated": s.deprecated, "is_family": s.is_family,
                    "source_name": SOURCE_NAME, "collected_at": collected_at,
                })
        return len(techniques) + len(software)


# DO UPDATE guarded by a WHERE of real differences: unchanged re-runs touch nothing.
_TECH_UPSERT = text("""
    INSERT INTO attack_technique (technique_id, name, description, stix_version, deprecated,
                                  tactics, platforms, source_name, collected_at)
    VALUES (:technique_id, :name, :description, :stix_version, :deprecated,
            CAST(:tactics AS text[]), CAST(:platforms AS text[]), :source_name, :collected_at)
    ON CONFLICT (technique_id) DO UPDATE SET
        name = EXCLUDED.name, description = EXCLUDED.description,
        stix_version = EXCLUDED.stix_version, deprecated = EXCLUDED.deprecated,
        tactics = EXCLUDED.tactics, platforms = EXCLUDED.platforms,
        source_name = EXCLUDED.source_name, collected_at = EXCLUDED.collected_at,
        updated_at = now()
    WHERE attack_technique.name IS DISTINCT FROM EXCLUDED.name
       OR attack_technique.description IS DISTINCT FROM EXCLUDED.description
       OR attack_technique.stix_version IS DISTINCT FROM EXCLUDED.stix_version
       OR attack_technique.deprecated IS DISTINCT FROM EXCLUDED.deprecated
       OR attack_technique.tactics IS DISTINCT FROM EXCLUDED.tactics
""")  # fmt: skip

_SOFT_UPSERT = text("""
    INSERT INTO attack_software (software_id, name, stix_type, stix_version, deprecated,
                                 is_family, source_name, collected_at)
    VALUES (:software_id, :name, CAST(:stix_type AS text), :stix_version, :deprecated,
            :is_family, :source_name, :collected_at)
    ON CONFLICT (software_id) DO UPDATE SET
        name = EXCLUDED.name, stix_version = EXCLUDED.stix_version,
        deprecated = EXCLUDED.deprecated, is_family = EXCLUDED.is_family,
        source_name = EXCLUDED.source_name, collected_at = EXCLUDED.collected_at,
        updated_at = now()
    WHERE attack_software.name IS DISTINCT FROM EXCLUDED.name
       OR attack_software.stix_version IS DISTINCT FROM EXCLUDED.stix_version
       OR attack_software.deprecated IS DISTINCT FROM EXCLUDED.deprecated
""")  # fmt: skip
