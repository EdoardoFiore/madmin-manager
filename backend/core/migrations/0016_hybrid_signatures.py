"""Hybrid release signatures (Ed25519 + ML-DSA): the signature of the index
may be the MADMIN-SIG container (up to protocol.SIG_MAX bytes, base64 here),
and the settings hold ML-DSA public keys (about 2.7 KB of PEM each)."""
from sqlalchemy import text

STEPS = (
    "ALTER TABLE release_index ALTER COLUMN sig_b64 TYPE VARCHAR(22000)",
    "ALTER TABLE system_settings ALTER COLUMN release_keys TYPE VARCHAR(20000)",
)


async def upgrade(conn):
    for step in STEPS:
        await conn.execute(text(step))
