from typing import Any
from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str
    name: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class CreateInvestigationRequest(BaseModel):
    title: str
    goal: str
    target_type: str | None = None
    target_url: str | None = None
    autonomy_level: str = "guided"
    budgets: dict[str, Any] = Field(
        default_factory=lambda: {"max_cost_usd": 5.0, "max_wall_seconds": 1800, "max_probe_runs": 50}
    )
    permission_basis: str = "own_it"
    permission_accepted: bool = False
    scope_hosts: list[str] = Field(default_factory=list)
    rate_limit_rps: float = 2.0
    context_notes: str = ""


class CommentRequest(BaseModel):
    body: str
    title: str = "Human Comment"


class PruneRequest(BaseModel):
    reason: str = "Pruned by user"


class ForkRequest(BaseModel):
    hint: str | None = None


class CheckpointAnswerRequest(BaseModel):
    answer: str
    action: str = "continue"  # continue | prune | stop


class VerdictRequest(BaseModel):
    verdict: str  # confirmed | rejected


class ShareRequest(BaseModel):
    email: str


class OidcCallbackRequest(BaseModel):
    code: str | None = None
    redirect_uri: str | None = None
    id_token: str | None = None
    subject: str | None = None
    email: str | None = None
    name: str | None = None


class EditNodeRequest(BaseModel):
    title: str
    body: str = ""
