"""Tests against the PostgreSQL service of ci.yml (DATABASE_URL): the schema
as init_db builds it, and the code that only means something with rows
behind it (command delivery, agent authentication, scope, the report).

The engine is module-global and its pooled connections belong to the event
loop that opened them: every test disposes it at the end. Helpers are in
dbhelpers.py."""
import pytest

from core.database import async_session_maker, engine, init_db
from manager import pki


@pytest.fixture
async def db():
    if not pki.is_initialized():
        pki.init(["manager.test"], ["127.0.0.1"])
    await init_db()
    yield
    await engine.dispose()


@pytest.fixture
async def session(db):
    async with async_session_maker() as s:
        yield s
