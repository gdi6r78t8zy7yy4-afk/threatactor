"""Auth baseline: controlled vocabularies, users, refresh-token families, API tokens.

Vocabularies are native Postgres enums so invalid values are rejected at the DB boundary
(ARCHITECTURE §4). TLP clearance ordering is enforced in application code (Phase 1 P1-05);
the enum only fixes the legal marking set here.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_auth"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VOCABULARIES: dict[str, list[str]] = {
    "tier_confidence": ["confirmed", "assessed", "suspected"],
    "attribution_level": ["identified", "assessed", "suspected", "unknown"],
    # Six-level intelligence-community confidence scale.
    "ic_confidence": [
        "confirmed",
        "almost_certain",
        "highly_likely",
        "probable",
        "possibly",
        "unlikely",
    ],
    "motivation_status": ["confirmed", "assessed", "unknown"],
    "user_role": ["admin", "analyst", "reader"],
    "tlp_marking": ["CLEAR", "GREEN", "AMBER", "RED"],
}


def upgrade() -> None:
    for name, values in _VOCABULARIES.items():
        joined = ", ".join(f"'{v}'" for v in values)
        op.execute(f"CREATE TYPE {name} AS ENUM ({joined})")

    op.create_table(
        "users",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("email", sa.Text(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.Enum(name="user_role", create_type=False), nullable=False,
                  server_default="reader"),
        sa.Column("clearance_tlp", sa.Enum(name="tlp_marking", create_type=False),
                  nullable=False, server_default="CLEAR"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.UniqueConstraint("email", name="u_users_email"),
    )

    op.create_table(
        "refresh_token_families",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("user_id", sa.UUID(), sa.ForeignKey("users.id", ondelete="CASCADE"),
                  nullable=False),
        # Hash of the currently valid refresh token; rotation replaces it atomically.
        sa.Column("current_token_hash", sa.Text(), nullable=False),
        sa.Column("rotated_from", sa.UUID(),
                  sa.ForeignKey("refresh_token_families.id", ondelete="SET NULL"), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.UniqueConstraint("current_token_hash", name="u_refresh_families_current_token_hash"),
    )
    op.create_index("ix_refresh_families_user_id", "refresh_token_families", ["user_id"])

    op.create_table(
        "api_tokens",
        sa.Column("id", sa.UUID(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False),
        sa.Column("scopes", sa.ARRAY(sa.Text()), nullable=False,
                  server_default=sa.text("'{}'::text[]")),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("users.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.UniqueConstraint("token_hash", name="u_api_tokens_token_hash"),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > created_at",
            name="ck_api_tokens_expiry_after_creation",
        ),
    )
    op.create_index("ix_api_tokens_created_by", "api_tokens", ["created_by"])


def downgrade() -> None:
    op.drop_table("api_tokens")
    op.drop_table("refresh_token_families")
    op.drop_table("users")
    for name in reversed(list(_VOCABULARIES)):
        op.execute(f"DROP TYPE {name}")
