"""
Automatic suspension of an automatic update ("Sospendi diffusione" without
an operator).

When an instance reports (state.autoupdate.last) that the automatic update
to a release rolled back or failed, the instances of rings 0-1 (the canaries
and the first night) that tried that release are counted: if at least
update_auto_hold_percent of them rolled back or failed, the release is held
for UPDATE_HOLD_MAX_DAYS (hold_by "auto") and the operators get an e-mail.
The later rings do not install it until an operator resumes it (Release >
Riprendi) or the hold ends; the instances honour a hold at most
UPDATE_HOLD_MAX_DAYS after the release's publication, so a security fix is
delayed, never stopped.

Once per release (Release.auto_hold_at): after an operator resumes it, new
failures do not hold it again. Rollouts and "Aggiorna" are not affected.
"""
import json
import logging
from datetime import datetime, timedelta
from typing import Optional

from sqlmodel import select

from manager.agents import protocol
from manager.models import Instance, Release

logger = logging.getLogger("madmin_manager.autohold")

HOLD_BY = "auto"
FAILED = ("rolled_back", "failed")
RINGS = (0, 1)


def failed_release(auto: Optional[dict]) -> Optional[str]:
    """The release of state.autoupdate.last when it rolled back or failed."""
    last = (auto or {}).get("last")
    if isinstance(last, dict) and last.get("result") in FAILED and last.get("release_id"):
        return str(last["release_id"])
    return None


def tally(rows, release_id: str, rings: int) -> tuple[int, int]:
    """(tried, failed) among the instances of rings 0-1, from
    (id, labels_json, autoupdate_json) rows."""
    from manager.agents.report import canary_label
    tried = failed = 0
    for instance_id, labels_json, auto_json in rows:
        try:
            last = (json.loads(auto_json or "{}") or {}).get("last")
        except (ValueError, AttributeError):
            continue
        if not isinstance(last, dict) or last.get("release_id") != release_id:
            continue
        if protocol.update_ring(instance_id, rings, canary_label(labels_json)) not in RINGS:
            continue
        tried += 1
        if last.get("result") in FAILED:
            failed += 1
    return tried, failed


async def check(session, release_id: str) -> bool:
    """Hold release_id when its failures in rings 0-1 reach the threshold.
    True when it was held now."""
    from core.settings.router import get_system_settings
    settings = await get_system_settings(session)
    percent = settings.update_auto_hold_percent
    if not percent:
        return False
    release = await session.get(Release, release_id)
    now = datetime.utcnow()
    if release is None or release.auto_hold_at is not None \
            or (release.hold_until is not None and release.hold_until > now):
        return False
    # The LIKE only narrows the rows: the release is compared after parsing
    rows = (await session.execute(
        select(Instance.id, Instance.labels_json, Instance.autoupdate_json)
        .where(Instance.status == "active", Instance.autoupdate_json.contains(release_id))
    )).all()
    tried, failed = tally(rows, release_id, settings.update_rings)
    if not failed or failed * 100 < percent * tried:
        return False
    release.hold_until = now + timedelta(days=protocol.UPDATE_HOLD_MAX_DAYS)
    release.hold_by = HOLD_BY
    release.auto_hold_at = now
    session.add(release)
    await session.commit()
    from manager.agents.report import invalidate_config
    invalidate_config()
    logger.warning("release %s held automatically: %d of %d instances of rings 0-1 failed", release_id,
                   failed, tried)
    from manager.notify import notify
    notify("autohold", release_id, f"Diffusione di {release_id} sospesa automaticamente",
           f"L'aggiornamento automatico a {release_id} è fallito o è stato annullato su {failed} delle {tried} "
           f"istanze dei primi turni (soglia {percent} %). Le altre istanze non la installano da sole per "
           f"{protocol.UPDATE_HOLD_MAX_DAYS} giorni al massimo dall'uscita.\n"
           f"Controllare i log nella pagina delle istanze, poi Release > Riprendi, oppure ritirarla "
           f"dall'indice firmato.")
    return True
