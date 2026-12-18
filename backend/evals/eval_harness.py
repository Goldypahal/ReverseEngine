import asyncio
import struct
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.db.models import Artifact, Branch, Investigation, ModelCall, Node, ProbeRun, User
from app.db.session import Base, async_session_factory, engine, init_db
from app.db.storage import store_artifact_bytes
from app.engine.agent import run_single_step
from app.llm.adapter import LLMAdapter, get_llm_adapter
from app.probes.sdk import KitRegistry


@dataclass
class EvalCaseResult:
    name: str
    difficulty: str
    passed: bool
    steps: int
    cost_usd: float
    probe_count: int


def generate_synthetic_corpus(base_dir: Path) -> list[dict[str, Any]]:
    cases = []

    # Level 1: Big-endian header + length-prefixed records + CRC32
    l1_dir = base_dir / "level1"
    l1_dir.mkdir(parents=True, exist_ok=True)
    l1_files = []
    for i in range(3):
        rec = f"alpha-{i}".encode()
        body = b"RSBF" + struct.pack(">HHH", 1, 1, len(rec)) + rec
        data = body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
        p = l1_dir / f"s{i}.bin"
        p.write_bytes(data)
        l1_files.append(p)
    cases.append({"name": "level_1_big_endian_crc32", "difficulty": "easy", "files": l1_files})

    # Level 2: Little-endian + uint8 + uint16 + 1-byte length + Adler32
    l2_dir = base_dir / "level2"
    l2_dir.mkdir(parents=True, exist_ok=True)
    l2_files = []
    for i in range(3):
        rec = f"beta-{i}".encode()
        body = b"MZ" + struct.pack("<BHB", 2, 1, len(rec)) + rec
        data = body + struct.pack("<I", zlib.adler32(body, 7) & 0xFFFFFFFF)
        p = l2_dir / f"s{i}.bin"
        p.write_bytes(data)
        l2_files.append(p)
    cases.append({"name": "level_2_little_endian_adler32", "difficulty": "medium", "files": l2_files})

    return cases


async def run_eval_suite(adapter: LLMAdapter | None = None, max_steps: int = 6) -> list[EvalCaseResult]:
    await init_db()
    llm = adapter or get_llm_adapter("mock")
    reg = KitRegistry()
    results: list[EvalCaseResult] = []

    with tempfile.TemporaryDirectory() as tmp:
        corpus = generate_synthetic_corpus(Path(tmp))
        for case in corpus:
            async with async_session_factory() as db:
                user = User(email=f"eval_{case['name']}@test.local", name="Eval", role="Owner", password_hash="x")
                db.add(user)
                await db.flush()
                inv = Investigation(
                    owner_id=user.id,
                    title=case["name"],
                    goal="Document this binary file format",
                    target_type="file_format",
                    autonomy_level="auto",
                    permission_basis="own_it",
                    permission_accepted=True,
                    status="running",
                )
                db.add(inv)
                await db.flush()
                branch = Branch(investigation_id=inv.id, active=True, hint="Eval")
                db.add(branch)
                await db.flush()
                db.add(Node(investigation_id=inv.id, branch_id=branch.id, type="observation", title="Start", body="Eval", created_by="user"))
                for fp in case["files"]:
                    uri, sha, sz = store_artifact_bytes(inv.id, fp.name, fp.read_bytes())
                    db.add(Artifact(investigation_id=inv.id, filename=fp.name, sha256=sha, size=sz, storage_uri=uri))
                await db.commit()

                steps = 0
                for _ in range(max_steps):
                    steps += 1
                    cont = await run_single_step(db, inv.id, reg, llm)
                    await db.commit()
                    if not cont:
                        break

                from sqlalchemy import select
                mcs = list((await db.execute(select(ModelCall).where(ModelCall.investigation_id == inv.id))).scalars().all())
                prs = list((await db.execute(select(ProbeRun).where(ProbeRun.investigation_id == inv.id))).scalars().all())
                cost = round(sum(m.cost_usd for m in mcs), 6)
                passed = any(p.exit_code == 0 for p in prs)
                results.append(
                    EvalCaseResult(
                        name=case["name"],
                        difficulty=case["difficulty"],
                        passed=passed,
                        steps=steps,
                        cost_usd=cost,
                        probe_count=len(prs),
                    )
                )
    return results


if __name__ == "__main__":
    out = asyncio.run(run_eval_suite())
    for r in out:
        print(r)
