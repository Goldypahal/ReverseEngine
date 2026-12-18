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
        if db.bind and db.bind.dialect.name != "sqlite":
            stmt = stmt.with_for_update()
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


async def replay_investigation_from_events(
    db: AsyncSession,
    investigation_id: str,
    up_to_seq: int | None = None,
) -> dict:
    """Reconstruct investigation state step by step from the event log alone (FR-61, AT-05)."""
    stmt = (
        select(Event)
        .where(Event.investigation_id == investigation_id)
        .order_by(Event.seq.asc())
    )
    if up_to_seq is not None:
        stmt = stmt.where(Event.seq <= up_to_seq)
    events = list((await db.execute(stmt)).scalars().all())

    state: dict = {
        "investigation_id": investigation_id,
        "status": "draft",
        "nodes": {},
        "findings": {},
        "probe_runs": [],
        "artifacts": [],
        "events_applied": 0,
    }
    for ev in events:
        p = ev.payload or {}
        if ev.type == "investigation_started":
            state["status"] = "running"
        elif ev.type == "investigation_paused":
            state["status"] = "paused"
        elif ev.type == "investigation_resumed":
            state["status"] = "running"
        elif ev.type == "investigation_stopped":
            state["status"] = "stopped"
        elif ev.type == "investigation_completed":
            state["status"] = "completed"
        elif ev.type == "artifact_uploaded":
            state["artifacts"].append({"id": p.get("artifact_id"), "filename": p.get("filename"), "sha256": p.get("sha256")})
        elif ev.type == "node_created":
            nid = p.get("node_id")
            if nid:
                state["nodes"][nid] = {
                    "id": nid,
                    "type": p.get("type"),
                    "title": p.get("title", ""),
                    "status": p.get("status", "active"),
                }
        elif ev.type == "probe_executed":
            state["probe_runs"].append({"id": p.get("probe_run_id"), "exit_code": p.get("exit_code")})
        elif ev.type == "finding_recorded":
            fid = p.get("finding_id")
            if fid:
                state["findings"][fid] = {"id": fid, "confidence": p.get("confidence"), "verdict": "none"}
        elif ev.type == "finding_verdict":
            fid = p.get("finding_id")
            if fid in state["findings"]:
                state["findings"][fid]["verdict"] = p.get("verdict")
        elif ev.type == "stuck_event":
            state["status"] = "waiting"
        elif ev.type == "checkpoint_answered":
            state["status"] = "stopped" if p.get("action") == "stop" else "running"
        state["events_applied"] += 1

    return state
