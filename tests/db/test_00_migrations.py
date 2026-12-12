"""Schema steps (core/migrations): forward only and idempotent. A database
from before the mechanism (version 0) runs every step over whatever it has,
so every step must also run over the current schema that create_all built.

Runs first (file name): it rebuilds the schema from nothing."""
from sqlalchemy import text

from core import migrations
from core.database import engine, init_db


async def _columns(table: str) -> set:
    async with engine.connect() as conn:
        rows = (await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = :t"), {"t": table})).all()
    return {r[0] for r in rows}


async def _set_version(v: int) -> None:
    async with engine.begin() as conn:
        await conn.execute(text("UPDATE schema_version SET version = :v WHERE component = 'manager'"), {"v": v})


async def test_steps_are_numbered():
    numbers = [n for n, _ in migrations.steps()]
    assert numbers == list(range(1, len(numbers) + 1))


async def test_fresh_database_records_the_latest_step():
    await engine.dispose()
    async with engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA public CASCADE"))
        await conn.execute(text("CREATE SCHEMA public"))
    await init_db()
    assert await migrations.current_version(engine) == len(migrations.steps())
    await engine.dispose()


async def test_every_step_runs_over_the_current_schema_twice():
    await init_db()
    for _ in range(2):
        await _set_version(0)
        await migrations.run(engine, fresh=False)
        assert await migrations.current_version(engine) == len(migrations.steps())
    await engine.dispose()


async def test_report_step_from_a_heartbeat_schema():
    """0011: a 1.12 database (heartbeat interval, no digest columns) keeps its
    interval under the new name and gets the new columns."""
    from core.database import async_session_maker
    from core.settings.router import get_system_settings
    await init_db()
    async with async_session_maker() as session:
        await get_system_settings(session)   # the row, created on first use
        await session.commit()
    async with engine.begin() as conn:
        await conn.execute(text("UPDATE system_settings SET agent_report_interval = 45"))
        await conn.execute(text("ALTER TABLE system_settings RENAME COLUMN agent_report_interval TO agent_heartbeat_interval"))
        await conn.execute(text("ALTER TABLE instance DROP COLUMN facts_digest"))
        await conn.execute(text("ALTER TABLE instance DROP COLUMN stats_history_json"))
    await _set_version(10)
    await migrations.run(engine, fresh=False)
    assert {"facts_digest", "stats_history_json"} <= await _columns("instance")
    cols = await _columns("system_settings")
    assert "agent_report_interval" in cols and "agent_heartbeat_interval" not in cols
    async with engine.connect() as conn:
        values = (await conn.execute(text("SELECT agent_report_interval FROM system_settings"))).scalars().all()
    assert values and set(values) == {45}
    await engine.dispose()


async def test_a_newer_schema_stops_the_startup():
    await init_db()
    await _set_version(len(migrations.steps()) + 1)
    try:
        await migrations.run(engine, fresh=False)
        raise AssertionError("a schema newer than the code must stop the startup")
    except RuntimeError:
        pass
    finally:
        await _set_version(len(migrations.steps()))
        await engine.dispose()
