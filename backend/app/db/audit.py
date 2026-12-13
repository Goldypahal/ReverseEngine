import asyncio
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Event

GENESIS_HASH = "0" * 64
_audit_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)


def compute_event_hash(prev_hash: str, timestamp: datetime, actor: str, event_type: str, payload: dict) -> str:
    canonical_payload = json.dumps(
        {
            "timestamp": timestamp.isoformat(),
            "actor": actor,
            "type": event_type,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest_input = f"{prev_hash}{canonical_payload}".encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()


async def append_event(
    db: AsyncSession,
    investigation_id: str,
    actor: str,
    event_type: str,
    payload: dict,
) -> Event:
    """Append an event to the hash-chained audit log, serialized per investigation (FR-60)."""
    async with _audit_locks[investigation_id]:
        stmt = (
            select(Event)
            .where(Event.investigation_id == investigation_id)
            .order_by(Event.seq.desc())
            .limit(1)
        )
        res = await db.execute(stmt)
        last_event = res.scalar_one_or_none()
        prev_hash = last_event.hash if last_event else GENESIS_HASH

        ts = datetime.now(timezone.utc)
        event_hash = compute_event_hash(prev_hash, ts, actor, event_type, payload)

        ev = Event(
            investigation_id=investigation_id,
            timestamp=ts,
            actor=actor,
            type=event_type,
            payload=payload,
            prev_hash=prev_hash,
            hash=event_hash,
        )
        db.add(ev)
        await db.flush()
        return ev


async def verify_hash_chain(db: AsyncSession, investigation_id: str) -> dict:
    """Verify the hash chain of an investigation's audit log (FR-63, AT-05)."""
    stmt = (
        select(Event)
        .where(Event.investigation_id == investigation_id)
        .order_by(Event.seq.asc())
    )
    res = await db.execute(stmt)
    events = list(res.scalars().all())

    expected_prev = GENESIS_HASH
    for idx, ev in enumerate(events):
        if ev.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_count": idx,
                "broken_at_seq": ev.seq,
                "reason": f"prev_hash mismatch at seq {ev.seq}",
            }
        ts = ev.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        recomputed = compute_event_hash(ev.prev_hash, ts, ev.actor, ev.type, ev.payload)
        if ev.hash != recomputed:
            return {
                "valid": False,
                "checked_count": idx,
                "broken_at_seq": ev.seq,
                "reason": f"hash mismatch at seq {ev.seq}",
            }
        expected_prev = ev.hash

    return {
        "valid": True,
        "checked_count": len(events),
        "broken_at_seq": None,
        "reason": None,
    }


async def export_events_jsonl(db: AsyncSession, investigation_id: str) -> str:
    """Export the full audit log as JSON Lines (FR-64)."""
    stmt = (
        select(Event)
        .where(Event.investigation_id == investigation_id)
        .order_by(Event.seq.asc())
    )
    res = await db.execute(stmt)
    lines = []
    for ev in res.scalars().all():
        lines.append(
            json.dumps(
                {
                    "seq": ev.seq,
                    "investigation_id": ev.investigation_id,
                    "timestamp": ev.timestamp.isoformat(),
                    "actor": ev.actor,
                    "type": ev.type,
                    "payload": ev.payload,
                    "prev_hash": ev.prev_hash,
                    "hash": ev.hash,
                }
            )
        )
    return "\n".join(lines)
