"""Store the final assessment summary alongside the scan."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "75d3a3c4f210"
down_revision = "41e37a6d9c20"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scans", sa.Column("summary", postgresql.JSONB(), nullable=True))


def downgrade():
    op.drop_column("scans", "summary")
