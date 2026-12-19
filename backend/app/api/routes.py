from urllib.parse import urlparse
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings

from app.api.auth import (
    create_access_token,
    decode_user_from_token,
    get_current_user,
    hash_password,
    require_investigation_access,
    verify_password,
)
from app.api.schemas import (
    CheckpointAnswerRequest,
    CommentRequest,
    CreateInvestigationRequest,
    EditNodeRequest,
    ForkRequest,
    LoginRequest,
    OidcCallbackRequest,
    PruneRequest,
    RegisterRequest,
    ShareRequest,
    VerdictRequest,
)
from app.db.audit import append_event, export_events_jsonl, replay_investigation_from_events, verify_hash_chain
from app.db.models import (
    Artifact,
    Branch,
    Edge,
    Finding,
    Investigation,
    InvestigationShare,
    ModelCall,
    Node,
    ProbeRun,
    StuckEvent,
    User,
)
from app.db.session import async_session_factory, get_db
from app.db.storage import delete_investigation_artifacts, store_artifact_bytes, stream_artifact_upload
from app.engine.agent import run_single_step, runner
from app.engine.safety import detect_prompt_injection, scan_and_redact_pii
from app.engine.spec_generator import generate_living_spec_markdown, render_minimal_pdf, render_spec_html
from app.engine.ws_manager import ws_manager
from app.llm.adapter import get_llm_adapter
from app.probes.sdk import execute_probe, run_kit_fixture_tests

router = APIRouter()


def _auto_classify_target(filename: str | None, text_hint: str = "") -> str:
    fn = (filename or "").lower()
    hint = text_hint.lower()
    if fn.endswith((".har", ".har.json")) or "api" in hint or "http" in hint or "endpoint" in hint:
        return "web_api"
    if fn.endswith((".pcap", ".pcapng")):
        return "network_capture"
    if fn.endswith((".exe", ".elf", ".so", ".dll", ".dylib")):
        return "binary"
    return "file_format"


@router.post("/auth/register")
async def register(req: RegisterRequest, db: AsyncSession = Depends(get_db)):
    existing = await db.execute(select(User).where(User.email == req.email))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Email already registered")
    # Public registration always assigns Investigator role; never trust client-supplied role
    user = User(email=req.email, name=req.name, role="Investigator", password_hash=hash_password(req.password))
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "token": create_access_token(user.id, user.role),
    }


@router.post("/auth/login")
async def login(req: LoginRequest, db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(User).where(User.email == req.email))
    user = res.scalar_one_or_none()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "token": create_access_token(user.id, user.role),
    }


async def _oidc_endpoints() -> dict[str, str]:
    base = settings.oidc_issuer_url.rstrip("/")
    defaults = {
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "jwks_uri": f"{base}/.well-known/jwks.json",
    }
    try:
        import httpx

        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(f"{base}/.well-known/openid-configuration")
            if r.status_code == 200:
                data = r.json()
                return {
                    "authorization_endpoint": data.get("authorization_endpoint", defaults["authorization_endpoint"]),
                    "token_endpoint": data.get("token_endpoint", defaults["token_endpoint"]),
                    "jwks_uri": data.get("jwks_uri", defaults["jwks_uri"]),
                }
    except Exception:
        pass
    return defaults


@router.get("/auth/oidc/login")
async def oidc_login(redirect_uri: str = Query(default="http://localhost:5173/callback")):
    if not settings.oidc_issuer_url or not settings.oidc_client_id:
        raise HTTPException(status_code=501, detail="OIDC is not configured (set OIDC_ISSUER_URL and OIDC_CLIENT_ID)")
    from urllib.parse import urlencode

    eps = await _oidc_endpoints()
    qs = urlencode(
        {
            "client_id": settings.oidc_client_id,
            "response_type": "code",
            "scope": "openid profile email",
            "redirect_uri": redirect_uri,
        }
    )
    return {"authorization_url": f"{eps['authorization_endpoint']}?{qs}"}


@router.post("/auth/oidc/callback")
async def oidc_callback(req: OidcCallbackRequest, db: AsyncSession = Depends(get_db)):
    if not settings.oidc_issuer_url:
        raise HTTPException(status_code=501, detail="OIDC is not configured")

    sub = req.subject
    email = req.email
    name = req.name
    id_token = req.id_token
    eps = await _oidc_endpoints()

    if req.code:
        import httpx

        async with httpx.AsyncClient(timeout=10.0) as client:
            tok_resp = await client.post(
                eps["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "code": req.code,
                    "client_id": settings.oidc_client_id,
                    "client_secret": settings.oidc_client_secret,
                    **({"redirect_uri": req.redirect_uri} if req.redirect_uri else {}),
                },
            )
            tok_resp.raise_for_status()
            id_token = tok_resp.json().get("id_token")

    if id_token:
        import jwt as pyjwt

        jwks_client = pyjwt.PyJWKClient(eps["jwks_uri"])
        signing_key = jwks_client.get_signing_key_from_jwt(id_token)
        claims = pyjwt.decode(id_token, signing_key.key, algorithms=["RS256"], audience=settings.oidc_client_id)
        sub = claims.get("sub")
        email = claims.get("email")
        name = claims.get("name")
    elif settings.app_env.lower() != "dev":
        raise HTTPException(status_code=400, detail="OIDC code or id_token required outside dev mode")

    if not sub or not email:
        raise HTTPException(status_code=400, detail="OIDC subject and email are required")
    res = await db.execute(select(User).where((User.sso_subject == req.subject) | (User.email == req.email)))
    user = res.scalar_one_or_none()
    if not user:
        user = User(
            email=req.email,
            name=req.name or req.email.split("@")[0],
            role="Investigator",
            sso_subject=req.subject,
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "token": create_access_token(user.id, user.role),
    }


@router.get("/metrics")
async def prometheus_metrics(db: AsyncSession = Depends(get_db)):
    """Prometheus text exposition metrics (NFR-18)."""
    inv_count = (await db.execute(select(func.count()).select_from(Investigation))).scalar() or 0
    pr_count = (await db.execute(select(func.count()).select_from(ProbeRun))).scalar() or 0
    mc_count = (await db.execute(select(func.count()).select_from(ModelCall))).scalar() or 0
    cost_sum = (await db.execute(select(func.coalesce(func.sum(ModelCall.cost_usd), 0.0)))).scalar() or 0.0
    lines = [
        "# TYPE reversescope_investigations_total gauge",
        f"reversescope_investigations_total {inv_count}",
        "# TYPE reversescope_probe_runs_total gauge",
        f"reversescope_probe_runs_total {pr_count}",
        "# TYPE reversescope_llm_calls_total gauge",
        f"reversescope_llm_calls_total {mc_count}",
        "# TYPE reversescope_llm_cost_usd_total gauge",
        f"reversescope_llm_cost_usd_total {float(cost_sum):.6f}",
    ]
    return PlainTextResponse(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@router.get("/kits")
async def list_kits(user: User = Depends(get_current_user)):
    return {"kits": runner.registry.list_kits()}


@router.post("/kits/test")
async def test_kits(user: User = Depends(get_current_user)):
    return run_kit_fixture_tests()


@router.get("/investigations")
async def list_investigations(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    stmt = select(Investigation).order_by(Investigation.created_at.desc())
    if user.role == "Reviewer":
        shared_ids = select(InvestigationShare.investigation_id).where(InvestigationShare.user_email == user.email)
        stmt = stmt.where(Investigation.id.in_(shared_ids))
    elif user.role != "Admin":
        stmt = stmt.where(Investigation.owner_id == user.id)
    res = await db.execute(stmt)
    invs = list(res.scalars().all())
    return {
        "investigations": [
            {
                "id": i.id,
                "title": i.title,
                "goal": i.goal,
                "target_type": i.target_type,
                "autonomy_level": i.autonomy_level,
                "status": i.status,
                "created_at": i.created_at.isoformat(),
            }
            for i in invs
        ]
    }


@router.post("/investigations")
async def create_investigation(
    req: CreateInvestigationRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if user.role == "Reviewer":
        raise HTTPException(status_code=403, detail="Reviewers cannot create investigations")
    target_type = req.target_type or ("web_api" if req.target_url else _auto_classify_target(None, req.goal))
    scope_hosts = list(req.scope_hosts)
    if req.target_url and not scope_hosts:
        parsed_host = urlparse(req.target_url).hostname
        if parsed_host:
            scope_hosts.append(parsed_host)
    inv = Investigation(
        owner_id=user.id,
        title=req.title,
        goal=req.goal,
        target_type=target_type,
        target_url=req.target_url,
        autonomy_level=req.autonomy_level,
        budgets=req.budgets,
        permission_basis=req.permission_basis,
        permission_accepted=req.permission_accepted,
        scope_hosts=scope_hosts,
        rate_limit_rps=max(0.1, float(req.rate_limit_rps)),
        context_notes=req.context_notes,
        status="draft",
    )
    db.add(inv)
    await db.flush()

    root_branch = Branch(investigation_id=inv.id, active=True, hint="Main investigation branch")
    db.add(root_branch)
    await db.flush()

    obs = Node(
        investigation_id=inv.id,
        branch_id=root_branch.id,
        type="observation",
        title="Investigation initialized",
        body=f"Goal: {inv.goal}\nTarget type: {inv.target_type}\nPermission: {inv.permission_basis}",
        confidence=1.0,
        status="confirmed",
        created_by="user",
    )
    db.add(obs)
    await db.flush()

    await append_event(
        db,
        inv.id,
        user.email,
        "investigation_created",
        {
            "investigation_id": inv.id,
            "title": inv.title,
            "target_type": inv.target_type,
            "permission_basis": inv.permission_basis,
            "permission_accepted": inv.permission_accepted,
        },
    )
    await db.commit()
    return {
        "id": inv.id,
        "title": inv.title,
        "target_type": inv.target_type,
        "status": inv.status,
        "branch_id": root_branch.id,
        "proposed_kits": [k.manifest.name for k in runner.registry.kits_for_target_type(inv.target_type)],
    }


@router.post("/investigations/{investigation_id}/artifacts")
async def upload_artifact(
    investigation_id: str,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    uri, sha256, size, head_sample = await stream_artifact_upload(investigation_id, file)
    art = Artifact(
        investigation_id=investigation_id,
        filename=file.filename or "upload.bin",
        sha256=sha256,
        size=size,
        mime=file.content_type or "application/octet-stream",
        storage_uri=uri,
        source="upload",
    )
    db.add(art)
    await db.flush()
    if inv.status == "draft":
        inv.target_type = _auto_classify_target(file.filename, inv.goal)
    await append_event(
        db,
        inv.id,
        user.email,
        "artifact_uploaded",
        {"artifact_id": art.id, "filename": art.filename, "sha256": sha256, "size": size},
    )
    sample_text = head_sample.decode("utf-8", errors="ignore")
    hits = detect_prompt_injection(sample_text)
    if hits:
        await append_event(
            db,
            inv.id,
            "system",
            "prompt_injection_detected",
            {"artifact_id": art.id, "filename": art.filename, "patterns": hits},
        )
    _, pii_types = scan_and_redact_pii(sample_text, redact=False)
    if pii_types:
        await append_event(
            db,
            inv.id,
            "system",
            "pii_detected",
            {"artifact_id": art.id, "filename": art.filename, "pii_types": pii_types},
        )
    await db.commit()
    return {"id": art.id, "filename": art.filename, "sha256": art.sha256, "size": art.size, "target_type": inv.target_type}


@router.post("/investigations/{investigation_id}/share")
async def share_investigation(
    investigation_id: str,
    req: ShareRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    share = InvestigationShare(
        investigation_id=inv.id,
        user_email=req.email,
        created_by=user.email,
    )
    db.add(share)
    await db.flush()
    await append_event(db, inv.id, user.email, "investigation_shared", {"reviewer_email": req.email, "share_id": share.id})
    await db.commit()
    return {"share_id": share.id, "share_token": share.share_token, "reviewer_email": req.email}


@router.get("/investigations/{investigation_id}")
async def get_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)
    arts = list((await db.execute(select(Artifact).where(Artifact.investigation_id == investigation_id))).scalars().all())
    mcs = list((await db.execute(select(ModelCall).where(ModelCall.investigation_id == investigation_id))).scalars().all())
    return {
        "id": inv.id,
        "title": inv.title,
        "goal": inv.goal,
        "target_type": inv.target_type,
        "target_url": inv.target_url,
        "autonomy_level": inv.autonomy_level,
        "budgets": inv.budgets,
        "permission_basis": inv.permission_basis,
        "permission_accepted": inv.permission_accepted,
        "scope_hosts": inv.scope_hosts,
        "rate_limit_rps": inv.rate_limit_rps,
        "status": inv.status,
        "spent_cost_usd": round(sum(m.cost_usd for m in mcs), 6),
        "artifacts": [{"id": a.id, "filename": a.filename, "sha256": a.sha256, "size": a.size} for a in arts],
    }


@router.delete("/investigations/{investigation_id}")
async def delete_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    await db.delete(inv)
    await db.commit()
    delete_investigation_artifacts(investigation_id)
    return {"deleted": True, "id": investigation_id}


@router.post("/investigations/{investigation_id}/start")
async def start_investigation(
    investigation_id: str,
    sync_steps: int = Query(default=0, ge=0, le=20),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    if not inv.permission_accepted:
        raise HTTPException(status_code=400, detail="SR-01: Permission declaration must be accepted before starting")
    inv.status = "running"
    await append_event(db, inv.id, user.email, "investigation_started", {"investigation_id": inv.id})
    await db.commit()

    if sync_steps > 0:
        adapter = get_llm_adapter()
        for _ in range(sync_steps):
            cont = await run_single_step(db, inv.id, runner.registry, adapter)
            await db.commit()
            if not cont:
                break
        await db.refresh(inv)
        return {"status": inv.status}

    await runner.start(investigation_id)
    return {"status": "running"}


@router.post("/investigations/{investigation_id}/pause")
async def pause_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    inv.status = "paused"
    await append_event(db, inv.id, user.email, "investigation_paused", {"investigation_id": inv.id})
    await db.commit()
    return {"status": inv.status}


@router.post("/investigations/{investigation_id}/resume")
async def resume_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    if not inv.permission_accepted:
        raise HTTPException(status_code=400, detail="SR-01: Permission declaration must be accepted before resuming")
    inv.status = "running"
    await append_event(db, inv.id, user.email, "investigation_resumed", {"investigation_id": inv.id})
    await db.commit()
    await runner.start(investigation_id)
    return {"status": "running"}


@router.post("/investigations/{investigation_id}/stop")
async def stop_investigation(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    inv.status = "stopped"
    await append_event(db, inv.id, user.email, "investigation_stopped", {"investigation_id": inv.id})
    await db.commit()
    return {"status": "stopped"}


@router.get("/investigations/{investigation_id}/graph")
async def get_graph(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)
    nodes = list((await db.execute(select(Node).where(Node.investigation_id == investigation_id).order_by(Node.created_at.asc()))).scalars().all())
    edges = list((await db.execute(select(Edge).where(Edge.investigation_id == investigation_id))).scalars().all())
    branches = list((await db.execute(select(Branch).where(Branch.investigation_id == investigation_id))).scalars().all())
    findings = list((await db.execute(select(Finding).where(Finding.investigation_id == investigation_id))).scalars().all())
    stuck_events = list((await db.execute(select(StuckEvent).where(StuckEvent.investigation_id == investigation_id))).scalars().all())
    mcs = list((await db.execute(select(ModelCall).where(ModelCall.investigation_id == investigation_id))).scalars().all())
    return {
        "investigation_status": inv.status,
        "spent_cost_usd": round(sum(m.cost_usd for m in mcs), 6),
        "nodes": [
            {
                "id": n.id,
                "branch_id": n.branch_id,
                "parent_ids": n.parent_ids,
                "type": n.type,
                "title": n.title,
                "body": n.body,
                "confidence": n.confidence,
                "status": n.status,
                "created_by": n.created_by,
                "metadata": n.metadata_json,
                "created_at": n.created_at.isoformat(),
            }
            for n in nodes
        ],
        "edges": [{"id": e.id, "from_node": e.from_node, "to_node": e.to_node, "relation": e.relation} for e in edges],
        "branches": [{"id": b.id, "forked_from_node": b.forked_from_node, "hint": b.hint, "active": b.active, "pruned_reason": b.pruned_reason} for b in branches],
        "findings": [
            {
                "id": f.id,
                "node_id": f.node_id,
                "statement": f.statement,
                "confidence": f.confidence,
                "evidence_for": f.evidence_for,
                "evidence_against": f.evidence_against,
                "human_verdict": f.human_verdict,
            }
            for f in findings
        ],
        "stuck_events": [
            {
                "id": s.id,
                "node_id": s.node_id,
                "trigger": s.trigger,
                "summary": s.summary,
                "questions": s.questions,
                "resolved_by_node": s.resolved_by_node,
            }
            for s in stuck_events
        ],
    }


@router.post("/nodes/{node_id}/comments")
async def add_comment(
    node_id: str,
    req: CommentRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    target = await db.get(Node, node_id)
    if not target:
        raise HTTPException(status_code=404, detail="Node not found")
    inv = await db.get(Investigation, target.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True, allow_reviewer_comment=True)

    c_node = Node(
        investigation_id=target.investigation_id,
        branch_id=target.branch_id,
        parent_ids=[target.id],
        type="comment",
        title=req.title,
        body=req.body,
        confidence=1.0,
        status="active",
        created_by="user",
    )
    db.add(c_node)
    await db.flush()
    db.add(Edge(investigation_id=target.investigation_id, from_node=c_node.id, to_node=target.id, relation="answers"))
    await append_event(
        db,
        target.investigation_id,
        user.email,
        "comment_added",
        {"target_node_id": node_id, "comment_node_id": c_node.id, "body": req.body},
    )
    await db.commit()
    return {"id": c_node.id, "type": "comment", "title": c_node.title, "body": c_node.body}


@router.post("/nodes/{node_id}/prune")
async def prune_branch(
    node_id: str,
    req: PruneRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    node = await db.get(Node, node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)

    # Prune ONLY the chosen subtree (node_id and its descendants)
    all_branch_nodes = list(
        (await db.execute(select(Node).where(Node.investigation_id == node.investigation_id, Node.branch_id == node.branch_id))).scalars().all()
    )
    children_map: dict[str, list[str]] = {}
    by_id = {n.id: n for n in all_branch_nodes}
    for n in all_branch_nodes:
        for pid in n.parent_ids or []:
            children_map.setdefault(pid, []).append(n.id)

    pruned_ids: list[str] = []
    queue = [node.id]
    while queue:
        cur = queue.pop(0)
        if cur in pruned_ids:
            continue
        pruned_ids.append(cur)
        if cur in by_id:
            by_id[cur].status = "pruned"
        queue.extend(children_map.get(cur, []))

    branch = await db.get(Branch, node.branch_id)
    remaining_active = [n for n in all_branch_nodes if n.id not in pruned_ids and n.status != "pruned"]
    if branch and not remaining_active:
        branch.active = False
        branch.pruned_reason = req.reason

    await append_event(
        db,
        node.investigation_id,
        user.email,
        "branch_pruned",
        {"node_id": node_id, "pruned_node_ids": pruned_ids, "branch_id": node.branch_id, "reason": req.reason},
    )
    await db.commit()
    return {"pruned": True, "pruned_node_ids": pruned_ids, "branch_id": node.branch_id, "reason": req.reason}


@router.post("/nodes/{node_id}/fork")
async def fork_branch(
    node_id: str,
    req: ForkRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    node = await db.get(Node, node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)

    new_branch = Branch(
        investigation_id=node.investigation_id,
        forked_from_node=node.id,
        hint=req.hint,
        active=True,
    )
    db.add(new_branch)
    await db.flush()
    fork_obs = Node(
        investigation_id=node.investigation_id,
        branch_id=new_branch.id,
        parent_ids=[node.id],
        type="observation",
        title="Forked branch",
        body=f"Forked from node {node.title}. Hint: {req.hint or 'none'}",
        confidence=1.0,
        status="active",
        created_by="user",
    )
    db.add(fork_obs)
    await db.flush()
    db.add(Edge(investigation_id=node.investigation_id, from_node=node.id, to_node=fork_obs.id, relation="derived_from"))
    await append_event(
        db,
        node.investigation_id,
        user.email,
        "branch_forked",
        {"from_node": node.id, "new_branch_id": new_branch.id, "hint": req.hint},
    )
    await db.commit()
    return {"branch_id": new_branch.id, "forked_from_node": node.id, "hint": req.hint}


@router.post("/nodes/{node_id}/rewind")
async def rewind_to_node(
    node_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Rewind to any node; later nodes are kept as an inactive branch, never deleted (FR-43)."""
    node = await db.get(Node, node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)

    old_branch = await db.get(Branch, node.branch_id)
    if old_branch:
        old_branch.active = False
        old_branch.pruned_reason = f"Rewound to node {node.id}"
    new_branch = Branch(
        investigation_id=node.investigation_id,
        forked_from_node=node.id,
        hint=f"Rewound to {node.title}",
        active=True,
    )
    db.add(new_branch)
    await db.flush()
    await append_event(
        db,
        node.investigation_id,
        user.email,
        "rewound",
        {"to_node": node.id, "new_branch_id": new_branch.id},
    )
    await db.commit()
    return {"rewound_to": node.id, "new_branch_id": new_branch.id}


@router.post("/nodes/{node_id}/approve")
async def approve_probe_node(
    node_id: str,
    resume: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    node = await db.get(Node, node_id)
    if not node or node.type != "probe":
        raise HTTPException(status_code=404, detail="Probe node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)

    if node.status != "waiting_for_human":
        raise HTTPException(status_code=409, detail="Probe node is not awaiting approval")

    meta = node.metadata_json or {}
    tool_name = meta.get("tool_name")
    params = meta.get("params", {})
    arts = list((await db.execute(select(Artifact).where(Artifact.investigation_id == node.investigation_id))).scalars().all())
    exec_res = execute_probe(
        runner.registry,
        tool_name,
        params,
        [a.storage_uri for a in arts],
        scope_hosts=inv.scope_hosts,
        rate_limit_rps=inv.rate_limit_rps,
    )
    node.status = "confirmed" if exec_res.exit_code == 0 else "refuted"
    pr = ProbeRun(
        investigation_id=node.investigation_id,
        node_id=node.id,
        kit=tool_name.split("__")[0],
        probe=tool_name.split("__")[1],
        params=params,
        tool_version=exec_res.tool_version,
        command=exec_res.command,
        exit_code=exec_res.exit_code,
        duration_ms=exec_res.duration_ms,
        approved_by=user.email,
    )
    db.add(pr)
    res_node = Node(
        investigation_id=node.investigation_id,
        branch_id=node.branch_id,
        parent_ids=[node.id],
        type="result",
        title=f"Result: {tool_name} (exit {exec_res.exit_code})",
        body=exec_res.stdout[:2000] if exec_res.stdout else exec_res.stderr[:2000],
        confidence=0.8 if exec_res.exit_code == 0 else 0.2,
        status="confirmed" if exec_res.exit_code == 0 else "refuted",
        created_by="agent",
        metadata_json={"output": exec_res.output},
    )
    db.add(res_node)
    await db.flush()
    if inv.status == "waiting":
        inv.status = "running"
    await append_event(
        db,
        node.investigation_id,
        user.email,
        "probe_approved",
        {"node_id": node.id, "probe_run_id": pr.id, "result_node_id": res_node.id, "approved_by": user.email, "exit_code": exec_res.exit_code},
    )
    await db.commit()
    if resume and inv.status == "running":
        await runner.start(node.investigation_id)
    return {"approved": True, "exit_code": exec_res.exit_code, "result_node_id": res_node.id, "investigation_status": inv.status}


@router.post("/nodes/{node_id}/reject")
async def reject_probe_node(
    node_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    node = await db.get(Node, node_id)
    if not node or node.type != "probe":
        raise HTTPException(status_code=404, detail="Probe node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    if node.status != "waiting_for_human":
        raise HTTPException(status_code=409, detail="Probe node is not awaiting approval")
    node.status = "refuted"
    if inv.status == "waiting":
        inv.status = "paused"
    await append_event(db, node.investigation_id, user.email, "probe_rejected", {"node_id": node.id})
    await db.commit()
    return {"rejected": True, "node_id": node.id, "investigation_status": inv.status}


@router.patch("/nodes/{node_id}")
async def edit_hypothesis_node(
    node_id: str,
    req: EditNodeRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Edit a hypothesis directly (FR-47)."""
    node = await db.get(Node, node_id)
    if not node or node.type != "hypothesis":
        raise HTTPException(status_code=404, detail="Hypothesis node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    node.title = req.title
    node.body = req.body or node.body
    node.created_by = "user"
    await append_event(db, node.investigation_id, user.email, "hypothesis_edited", {"node_id": node.id, "title": req.title})
    await db.commit()
    return {"id": node.id, "title": node.title, "body": node.body}


@router.post("/nodes/{node_id}/rerun")
async def rerun_probe_node(
    node_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Re-run a probe node with identical parameters for reproducibility."""
    node = await db.get(Node, node_id)
    if not node or node.type != "probe":
        raise HTTPException(status_code=404, detail="Probe node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)
    meta = node.metadata_json or {}
    tool_name = meta.get("tool_name")
    params = meta.get("params", {})
    arts = list((await db.execute(select(Artifact).where(Artifact.investigation_id == node.investigation_id))).scalars().all())
    exec_res = execute_probe(
        runner.registry,
        tool_name,
        params,
        [a.storage_uri for a in arts],
        scope_hosts=inv.scope_hosts,
        rate_limit_rps=inv.rate_limit_rps,
    )
    pr = ProbeRun(
        investigation_id=node.investigation_id,
        node_id=node.id,
        kit=tool_name.split("__")[0],
        probe=tool_name.split("__")[1],
        params=params,
        tool_version=exec_res.tool_version,
        command=exec_res.command,
        exit_code=exec_res.exit_code,
        duration_ms=exec_res.duration_ms,
        approved_by=user.email,
    )
    db.add(pr)
    res_node = Node(
        investigation_id=node.investigation_id,
        branch_id=node.branch_id,
        parent_ids=[node.id],
        type="result",
        title=f"Re-run Result: {tool_name} (exit {exec_res.exit_code})",
        body=exec_res.stdout[:2000] if exec_res.stdout else exec_res.stderr[:2000],
        confidence=0.85 if exec_res.exit_code == 0 else 0.25,
        status="confirmed" if exec_res.exit_code == 0 else "refuted",
        created_by="user",
        metadata_json={"output": exec_res.output, "rerun": True},
    )
    db.add(res_node)
    await db.flush()
    await append_event(db, node.investigation_id, user.email, "probe_rerun", {"probe_node_id": node.id, "probe_run_id": pr.id, "exit_code": exec_res.exit_code})
    await db.commit()
    return {"rerun": True, "exit_code": exec_res.exit_code, "result_node_id": res_node.id}


@router.post("/findings/{finding_id}/verdict")
async def set_finding_verdict(
    finding_id: str,
    req: VerdictRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    f = await db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    inv = await db.get(Investigation, f.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)

    f.human_verdict = req.verdict
    node = await db.get(Node, f.node_id)
    if node:
        node.status = "confirmed" if req.verdict == "confirmed" else "refuted"

    # FR-46: Update dependent findings sharing evidence or parent lineage
    other_findings = list(
        (await db.execute(select(Finding).where(Finding.investigation_id == f.investigation_id, Finding.id != f.id))).scalars().all()
    )
    shared_ev = set(f.evidence_for or [])
    updated_dependents = []
    for dep in other_findings:
        if shared_ev and shared_ev.intersection(dep.evidence_for or []):
            if req.verdict == "rejected":
                dep.confidence = round(min(dep.confidence, 0.5), 3)
                dep.evidence_against = list(set((dep.evidence_against or []) + [f.node_id]))
            elif req.verdict == "confirmed":
                dep.confidence = round(min(1.0, dep.confidence + 0.05), 3)
            updated_dependents.append(dep.id)

    await append_event(
        db,
        f.investigation_id,
        user.email,
        "finding_verdict",
        {"finding_id": finding_id, "verdict": req.verdict, "updated_dependents": updated_dependents},
    )
    await db.commit()
    return {"id": f.id, "human_verdict": f.human_verdict, "updated_dependents": updated_dependents}


@router.get("/nodes/{node_id}/why")
async def why_node(
    node_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Answer 'why did you do this?' for any node (FR-62)."""
    node = await db.get(Node, node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    inv = await db.get(Investigation, node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)

    parents = []
    for pid in node.parent_ids or []:
        p = await db.get(Node, pid)
        if p and p.created_at <= node.created_at:
            parents.append({"id": p.id, "type": p.type, "title": p.title, "body": p.body, "created_at": p.created_at.isoformat()})

    # Include all prior evidence (result/observation/comment nodes) available at that moment
    prior_res = await db.execute(
        select(Node)
        .where(
            Node.investigation_id == node.investigation_id,
            Node.created_at <= node.created_at,
            Node.id != node.id,
            Node.type.in_(["observation", "result", "comment"]),
        )
        .order_by(Node.created_at.asc())
    )
    available_evidence = [
        {"id": e.id, "type": e.type, "title": e.title, "created_at": e.created_at.isoformat()}
        for e in prior_res.scalars().all()
    ]
    return {
        "node_id": node.id,
        "type": node.type,
        "title": node.title,
        "reasoning": node.body,
        "metadata": node.metadata_json,
        "parent_evidence": parents,
        "available_evidence_at_moment": available_evidence,
    }


@router.post("/checkpoints/{checkpoint_id}/answer")
async def answer_checkpoint(
    checkpoint_id: str,
    req: CheckpointAnswerRequest,
    resume: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Answer a stuck event checkpoint (FR-54)."""
    cp_node = await db.get(Node, checkpoint_id)
    if not cp_node:
        raise HTTPException(status_code=404, detail="Checkpoint node not found")
    inv = await db.get(Investigation, cp_node.investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=True)

    ans_node = Node(
        investigation_id=cp_node.investigation_id,
        branch_id=cp_node.branch_id,
        parent_ids=[cp_node.id],
        type="comment",
        title="Checkpoint Answer",
        body=req.answer,
        confidence=1.0,
        status="confirmed",
        created_by="user",
    )
    db.add(ans_node)
    await db.flush()
    db.add(Edge(investigation_id=cp_node.investigation_id, from_node=ans_node.id, to_node=cp_node.id, relation="answers"))

    se_res = await db.execute(select(StuckEvent).where(StuckEvent.node_id == cp_node.id))
    se = se_res.scalar_one_or_none()
    if se:
        se.resolved_by_node = ans_node.id

    if req.action == "prune":
        cp_node.status = "pruned"
        branch = await db.get(Branch, cp_node.branch_id)
        if branch:
            branch.active = False
            branch.pruned_reason = req.answer or "Pruned at checkpoint"
        inv.status = "paused"
        await append_event(
            db,
            cp_node.investigation_id,
            user.email,
            "branch_pruned",
            {"node_id": cp_node.id, "branch_id": cp_node.branch_id, "reason": req.answer},
        )
    elif req.action == "stop":
        cp_node.status = "confirmed"
        inv.status = "stopped"
    else:
        cp_node.status = "confirmed"
        inv.status = "running"

    await append_event(
        db,
        cp_node.investigation_id,
        user.email,
        "checkpoint_answered",
        {"checkpoint_id": checkpoint_id, "answer_node_id": ans_node.id, "action": req.action},
    )
    await db.commit()

    if resume and inv.status == "running":
        await runner.start(cp_node.investigation_id)

    return {"resolved": True, "answer_node_id": ans_node.id, "investigation_status": inv.status}


@router.get("/investigations/{investigation_id}/spec")
async def export_spec(
    investigation_id: str,
    format: str = Query(default="md", pattern="^(md|html|pdf)$"),
    redact: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)

    findings = list((await db.execute(select(Finding).where(Finding.investigation_id == investigation_id))).scalars().all())
    prs = list((await db.execute(select(ProbeRun).where(ProbeRun.investigation_id == investigation_id))).scalars().all())
    res_nodes = list((await db.execute(select(Node).where(Node.investigation_id == investigation_id, Node.type == "result"))).scalars().all())
    node_outputs = {n.parent_ids[0]: (n.metadata_json or {}).get("output", {}) for n in res_nodes if n.parent_ids}

    md_text = generate_living_spec_markdown(
        investigation={"id": inv.id, "title": inv.title, "target_type": inv.target_type, "goal": inv.goal, "permission_basis": inv.permission_basis},
        findings=[
            {
                "statement": f.statement,
                "confidence": f.confidence,
                "evidence_for": f.evidence_for,
                "human_verdict": f.human_verdict,
            }
            for f in findings
        ],
        probe_runs=[{"probe": pr.probe, "output_preview": node_outputs.get(pr.node_id, {})} for pr in prs],
    )
    if redact:
        md_text, _ = scan_and_redact_pii(md_text, redact=True)
    if format == "html":
        return HTMLResponse(content=render_spec_html(md_text, inv.title))
    if format == "pdf":
        return Response(content=render_minimal_pdf(md_text), media_type="application/pdf")
    return PlainTextResponse(content=md_text, media_type="text/markdown")


@router.get("/investigations/{investigation_id}/events")
async def get_events_jsonl(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)
    text = await export_events_jsonl(db, investigation_id)
    return PlainTextResponse(content=text, media_type="application/x-ndjson")


@router.get("/investigations/{investigation_id}/events/verify")
async def verify_events(
    investigation_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)
    return await verify_hash_chain(db, investigation_id)


@router.get("/investigations/{investigation_id}/replay")
async def replay_investigation(
    investigation_id: str,
    up_to_seq: int | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    inv = await db.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    await require_investigation_access(inv, user, db, write=False)
    return await replay_investigation_from_events(db, investigation_id, up_to_seq=up_to_seq)


@router.websocket("/investigations/{investigation_id}/stream")
async def stream_investigation(websocket: WebSocket, investigation_id: str, token: str | None = Query(default=None)):
    auth_header = websocket.headers.get("authorization", "")
    raw_token = token or (auth_header.split(" ", 1)[1] if auth_header.lower().startswith("bearer ") else None)
    if not raw_token:
        await websocket.close(code=4401)
        return
    async with async_session_factory() as db:
        try:
            user = await decode_user_from_token(raw_token, db)
            inv = await db.get(Investigation, investigation_id)
            if not inv:
                await websocket.close(code=4404)
                return
            await require_investigation_access(inv, user, db, write=False)
        except HTTPException:
            await websocket.close(code=4403)
            return

    await ws_manager.connect(investigation_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(investigation_id, websocket)
