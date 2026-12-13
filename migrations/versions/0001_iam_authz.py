"""IAM authz baseline schema (SQLite and PostgreSQL 16 compatible).

Revision ID: 0001_iam_authz
Revises:
Create Date: 2026-12-13
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_iam_authz"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), nullable=False),
        sa.Column("display_name", sa.String(length=64), nullable=False, server_default=sa.text("''")),
        sa.Column("token_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
    )
    op.create_index("ix_users_org_id", "users", ["org_id"])

    op.create_table(
        "roles",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False, server_default=sa.text("''")),
        sa.UniqueConstraint("org_id", "code", name="uq_roles_org_code"),
    )
    op.create_index("ix_roles_org_id", "roles", ["org_id"])

    op.create_table(
        "user_roles",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role_id", sa.Integer(), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("site_id", sa.Integer(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_user_roles_user_id", "user_roles", ["user_id"])
    op.create_index("ix_user_roles_role_id", "user_roles", ["role_id"])
    op.create_index("ix_user_roles_site_id", "user_roles", ["site_id"])

    op.create_table(
        "role_permissions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("role_id", sa.Integer(), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("permission_code", sa.String(length=64), nullable=False),
        sa.Column("data_scope", sa.String(length=8), nullable=False),
        sa.UniqueConstraint("role_id", "permission_code", name="uq_role_permissions_role_code"),
        sa.CheckConstraint(
            "data_scope IN ('org', 'site', 'self')",
            name="ck_role_permissions_data_scope",
        ),
    )
    op.create_index("ix_role_permissions_role_id", "role_permissions", ["role_id"])
    op.create_index("ix_role_permissions_permission_code", "role_permissions", ["permission_code"])

    op.create_table(
        "permissions",
        sa.Column("code", sa.String(length=64), primary_key=True),
        sa.Column("is_sensitive", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=sa.text("''")),
    )

    op.create_table(
        "auth_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("event", sa.String(length=64), nullable=False, server_default="sensitive_permission_used"),
        sa.Column("permission_code", sa.String(length=64), nullable=False),
        sa.Column("path", sa.String(length=255), nullable=False, server_default=sa.text("''")),
        sa.Column("target_id", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
    )
    op.create_index("ix_auth_events_user_id", "auth_events", ["user_id"])
    op.create_index("ix_auth_events_permission_code", "auth_events", ["permission_code"])


def downgrade() -> None:
    op.drop_table("auth_events")
    op.drop_table("permissions")
    op.drop_table("role_permissions")
    op.drop_table("user_roles")
    op.drop_table("roles")
    op.drop_table("users")
