"""Link modes: what an instance shares (managed | presence), when it left,
and the scope of its certificates (full | repo)."""
from sqlalchemy import text

STEPS = (
    "ALTER TABLE instance ADD COLUMN IF NOT EXISTS link_mode VARCHAR(10) NOT NULL DEFAULT 'managed'",
    "ALTER TABLE instance ADD COLUMN IF NOT EXISTS left_at TIMESTAMP WITHOUT TIME ZONE",
    "ALTER TABLE agent_certificate ADD COLUMN IF NOT EXISTS scope VARCHAR(10) NOT NULL DEFAULT 'full'",
)


async def upgrade(conn):
    for step in STEPS:
        await conn.execute(text(step))
