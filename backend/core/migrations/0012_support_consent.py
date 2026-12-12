"""Support access given by the customer: what the instance allows, as its
last report said. The support_request table is new (create_all)."""
from sqlalchemy import text

STEPS = (
    "ALTER TABLE instance ADD COLUMN IF NOT EXISTS support_consent_json VARCHAR NOT NULL DEFAULT '{}'",
)


async def upgrade(conn):
    for step in STEPS:
        await conn.execute(text(step))
