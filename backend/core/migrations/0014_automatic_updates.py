"""Automatic updates: rings of the instances, the hold of a release, what
an instance plans."""
from sqlalchemy import text

STEPS = (
    "ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS update_rings INTEGER NOT NULL DEFAULT 4",
    "ALTER TABLE release ADD COLUMN IF NOT EXISTS hold_until TIMESTAMP WITHOUT TIME ZONE",
    "ALTER TABLE release ADD COLUMN IF NOT EXISTS hold_by VARCHAR(100) NOT NULL DEFAULT ''",
    "ALTER TABLE instance ADD COLUMN IF NOT EXISTS autoupdate_json TEXT NOT NULL DEFAULT '{}'",
)


async def upgrade(conn):
    for step in STEPS:
        await conn.execute(text(step))
