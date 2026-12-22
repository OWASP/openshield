"""Store read-only investigations, their evidence, and versioned change proposals.

Evidence, events and proposals cannot be edited after they are written. The one
row in ``change_actions`` per proposal is what stops a proposal being decided or
applied twice.

Revision ID: d5e7f9a1b3c4
Revises: c3e5f7a9b1d2
Create Date: 2026-12-22 06:00:00.000000
"""

from typing import Sequence, Union

from alembic import op

revision: str = "d5e7f9a1b3c4"
down_revision: Union[str, Sequence[str], None] = "c3e5f7a9b1d2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_IMMUTABLE = ("investigation_evidence", "investigation_events", "change_proposals")


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE investigations (
            run_id UUID PRIMARY KEY,
            provider TEXT NOT NULL,
            subscription_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            finding_id INTEGER REFERENCES findings (id) ON DELETE SET NULL,
            goal TEXT NOT NULL,
            model_profile TEXT,
            limits JSONB NOT NULL,
            requested_by TEXT NOT NULL,
            request_key TEXT,
            status TEXT NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'running', 'paused', 'completed', 'stopped', 'cancelled')),
            stop_reason TEXT,
            current_proposal_id UUID,
            model_calls INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            started_at TIMESTAMPTZ,
            deadline_at TIMESTAMPTZ,
            paused_at TIMESTAMPTZ,
            completed_at TIMESTAMPTZ,
            next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            lease_owner TEXT,
            lease_expires_at TIMESTAMPTZ,
            fencing_token BIGINT NOT NULL DEFAULT 0
        );
        CREATE UNIQUE INDEX uq_investigations_request
            ON investigations (requested_by, request_key) WHERE request_key IS NOT NULL;
        CREATE INDEX idx_investigations_account
            ON investigations (provider, lower(subscription_id), created_at DESC);
        CREATE INDEX idx_investigations_due
            ON investigations (next_attempt_at) WHERE status IN ('queued', 'running');

        CREATE TABLE investigation_evidence (
            evidence_id BIGSERIAL PRIMARY KEY,
            run_id UUID NOT NULL REFERENCES investigations (run_id),
            operation TEXT NOT NULL,
            purpose TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            observed JSONB NOT NULL,
            limits TEXT NOT NULL,
            collected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX idx_investigation_evidence_run ON investigation_evidence (run_id, evidence_id);

        CREATE TABLE investigation_steps (
            run_id UUID NOT NULL REFERENCES investigations (run_id),
            step TEXT NOT NULL,
            position SMALLINT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'gap', 'skipped')),
            attempts INTEGER NOT NULL DEFAULT 0,
            evidence_id BIGINT REFERENCES investigation_evidence (evidence_id),
            detail JSONB NOT NULL DEFAULT '{}'::jsonb,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (run_id, step)
        );

        CREATE TABLE change_proposals (
            proposal_id UUID PRIMARY KEY,
            run_id UUID NOT NULL REFERENCES investigations (run_id),
            version INTEGER NOT NULL,
            operation TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            content JSONB NOT NULL,
            content_sha256 TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMPTZ NOT NULL,
            UNIQUE (run_id, version)
        );
        ALTER TABLE investigations ADD CONSTRAINT investigations_current_proposal_fkey
            FOREIGN KEY (current_proposal_id) REFERENCES change_proposals (proposal_id);

        CREATE TABLE change_actions (
            proposal_id UUID PRIMARY KEY REFERENCES change_proposals (proposal_id),
            content_sha256 TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
            decided_by TEXT NOT NULL,
            note TEXT NOT NULL,
            decided_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            status TEXT NOT NULL CHECK (status IN ('rejected', 'approved', 'applying', 'applied',
                'verification_pending', 'verified', 'failed', 'blocked')),
            reason TEXT,
            write_attempts INTEGER NOT NULL DEFAULT 0,
            read_attempts INTEGER NOT NULL DEFAULT 0,
            before_evidence_id BIGINT REFERENCES investigation_evidence (evidence_id),
            after_evidence_id BIGINT REFERENCES investigation_evidence (evidence_id),
            write_started_at TIMESTAMPTZ,
            applied_at TIMESTAMPTZ,
            verified_at TIMESTAMPTZ,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            next_attempt_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
            lease_owner TEXT,
            lease_expires_at TIMESTAMPTZ,
            fencing_token BIGINT NOT NULL DEFAULT 0
        );

        CREATE TABLE investigation_events (
            event_id BIGSERIAL PRIMARY KEY,
            run_id UUID NOT NULL REFERENCES investigations (run_id),
            proposal_id UUID REFERENCES change_proposals (proposal_id),
            event TEXT NOT NULL,
            actor TEXT NOT NULL,
            detail JSONB NOT NULL DEFAULT '{}'::jsonb,
            occurred_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX idx_investigation_events_run ON investigation_events (run_id, event_id);

        CREATE FUNCTION investigation_record_is_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION '% rows cannot be changed', TG_TABLE_NAME;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    for table in _IMMUTABLE:
        op.execute(
            f"CREATE TRIGGER trg_{table}_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION investigation_record_is_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER trg_{table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION investigation_record_is_immutable()"
        )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE investigations DROP CONSTRAINT investigations_current_proposal_fkey;
        DROP TABLE investigation_events, change_actions, change_proposals, investigation_steps,
            investigation_evidence, investigations;
        DROP FUNCTION investigation_record_is_immutable();
        """
    )
