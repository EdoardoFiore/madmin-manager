"""
The fleet's updates (view Aggiornamenti): for the instances the user sees,
where each stands against the signed release index.

- support: supported, expiring (EOL_WARN_DAYS or less), expired (past
  supported_until: the forced update follows EOL_GRACE_DAYS later),
  unknown (the installed release is not in the index);
- the newest security release it has not installed yet;
- the automatic update it planned and the outcome of the last one
  (state.autoupdate, as the reports said);
- the releases on hold, by an operator or automatically (autohold.py).

Read only: nothing here changes what the instances do. Active instances
only (a disconnected one no longer reports its version).
"""
import json
import time
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from core.auth.dependencies import require_permission
from core.auth.models import User
from core.database import get_session
from core.settings.router import get_system_settings

from manager import scope
from manager.agents import protocol
from manager.agents.report import canary_label
from manager.models import Instance, Release
from . import index as release_index, service

router = APIRouter(prefix="/api/updates", tags=["Releases"])

DAY = 86400
LIST_MAX = 1000


def _auto(raw: str) -> dict:
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _entry_of(index: dict, version: str, build: str) -> Optional[dict]:
    """The index entry of the installed release: <version>+<build>."""
    if not version or not build:
        return None
    return protocol.index_entry(index, f"{version}+{build}")


def classify(entry: Optional[dict], now: float) -> tuple[str, Optional[int]]:
    """(support state, days left)."""
    if entry is None:
        return "unknown", None
    days = int((protocol.iso_time(entry["supported_until"]) - now) // DAY)
    if days < 0:
        return "expired", days
    if days <= protocol.EOL_WARN_DAYS:
        return "expiring", days
    return "supported", days


def security_pending(index: dict, version: str) -> Optional[dict]:
    """The newest stable security release newer than `version`."""
    mine = service.semver(version)
    best = None
    for e in index["releases"]:
        if e["withdrawn"] or e["channel"] != "stable" or e["security"] == "none":
            continue
        if service.semver(e["version"]) <= mine:
            continue
        if best is None or service.semver(e["version"]) > service.semver(best["version"]):
            best = e
    return best


def fleet(index: Optional[dict], instances, rings: int, holds, now: Optional[float] = None) -> dict:
    now = time.time() if now is None else now
    counts = {"total": 0, "supported": 0, "expiring": 0, "expired": 0, "unknown": 0,
              "security_pending": 0, "planned": 0, "failed": 0}
    versions: dict = {}
    listed = []
    for inst in instances:
        counts["total"] += 1
        entry = _entry_of(index, inst.madmin_version, inst.build) if index else None
        state, days = classify(entry, now)
        counts[state] += 1
        pending = security_pending(index, inst.madmin_version) if index else None
        auto = _auto(inst.autoupdate_json)
        planned = auto.get("planned") if isinstance(auto.get("planned"), dict) else None
        last = auto.get("last") if isinstance(auto.get("last"), dict) else None
        failed = bool(last and last.get("result") in ("rolled_back", "failed"))
        counts["security_pending"] += bool(pending)
        counts["planned"] += bool(planned)
        counts["failed"] += failed
        key = inst.madmin_version or "?"
        v = versions.setdefault(key, {"version": key, "count": 0, "state": state,
                                      "supported_until": entry["supported_until"] if entry else None,
                                      "security": entry["security"] if entry else None})
        v["count"] += 1
        if state != "supported" or pending or planned or failed:
            listed.append({
                "id": inst.id, "name": inst.name, "version": inst.madmin_version, "link_mode": inst.link_mode,
                "state": state, "eol_days": days,
                "security_pending": pending["release_id"] if pending else None,
                "security_level": pending["security"] if pending else None,
                "ring": protocol.update_ring(inst.id, rings, canary_label(inst.labels_json)),
                "planned": planned, "last": last, "failed": failed,
            })
    order = {"expired": 0, "expiring": 1, "unknown": 2, "supported": 3}
    listed.sort(key=lambda r: (not r["failed"], order[r["state"]], r["security_pending"] is None, r["name"]))
    return {
        "index": ({"serial": index["serial"], "expires": index["expires"],
                   "expired": protocol.index_expired(index, now)} if index else None),
        "rings": rings,
        "counts": counts,
        "versions": sorted(versions.values(), key=lambda v: service.semver(v["version"]), reverse=True),
        "instances": listed[:LIST_MAX],
        "truncated": len(listed) > LIST_MAX,
        "holds": [{"release_id": r.id, "version": r.version, "hold_until": r.hold_until, "hold_by": r.hold_by,
                   "auto": r.hold_by == "auto"} for r in holds],
    }


@router.get("/fleet")
async def get_fleet(session: AsyncSession = Depends(get_session),
                    user: User = Depends(require_permission("scope.view"))):
    row = await release_index.current(session)
    index = release_index.parsed(row) if row is not None else None
    rings = (await get_system_settings(session)).update_rings
    instances = (await session.execute(scope.filter_instances(
        select(Instance).where(Instance.status == "active").order_by(Instance.name),
        await scope.group_ids(session, user)))).scalars().all()
    holds = (await session.execute(select(Release).where(Release.hold_until > datetime.utcnow())
                                   .order_by(Release.hold_until))).scalars().all()
    return fleet(index, instances, rings, holds)
