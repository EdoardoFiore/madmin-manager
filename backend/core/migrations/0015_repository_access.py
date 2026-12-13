"""Access to the release repository (registered | public) and the
automatic suspension of a release after failures."""
from sqlalchemy import text

STEPS = (
    "ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS repo_access VARCHAR(12) NOT NULL DEFAULT 'registered'",
    "ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS update_auto_hold_percent INTEGER NOT NULL DEFAULT 10",
    "ALTER TABLE release ADD COLUMN IF NOT EXISTS auto_hold_at TIMESTAMP WITHOUT TIME ZONE",
)


async def upgrade(conn):
    for step in STEPS:
        await conn.execute(text(step))
