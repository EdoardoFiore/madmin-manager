"""Protocol v1 rewritten (report + session): the stored facts' digest, the
coarse stats history, and the heartbeat interval renamed report interval."""
from sqlalchemy import text

STEPS = (
    "ALTER TABLE instance ADD COLUMN IF NOT EXISTS facts_digest VARCHAR(64) NOT NULL DEFAULT ''",
    "ALTER TABLE instance ADD COLUMN IF NOT EXISTS stats_history_json VARCHAR NOT NULL DEFAULT '{}'",
    """DO $$ BEGIN
         IF EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_name = 'system_settings' AND column_name = 'agent_heartbeat_interval') THEN
           ALTER TABLE system_settings RENAME COLUMN agent_heartbeat_interval TO agent_report_interval;
         END IF;
       END $$""",
    "ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS agent_report_interval INTEGER NOT NULL DEFAULT 60",
)


async def upgrade(conn):
    for step in STEPS:
        await conn.execute(text(step))
