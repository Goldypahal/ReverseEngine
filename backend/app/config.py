from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_JWT_SECRET = "reversescope-dev-secret-key-change-me"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "ReverseScope"
    app_env: str = "dev"  # dev | staging | prod
    database_url: str = "sqlite+aiosqlite:///./data/reversescope.db"
    artifact_dir: Path = Path("./data/artifacts")
    kits_dir: Path = Path("../kits")

    llm_provider: str = "mock"  # claude | nvidia | mock
    anthropic_api_key: str = ""
    claude_model: str = "claude-sonnet-5-5"
    nvidia_api_key: str = ""
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    nvidia_model: str = "nvidia/nemotron-3-ultra-550b-a55b"

    jwt_secret: str = DEFAULT_JWT_SECRET
    jwt_algorithm: str = "HS256"
    token_expire_minutes: int = 60 * 24

    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    probe_runner_url: str = ""
    sandbox_mode: str = "subprocess"  # subprocess | runner | docker

    # OIDC / SSO (FR-80)
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""

    # Storage & Notifications (SRS 2.5, FR-53)
    storage_backend: str = "local"  # local | s3
    s3_bucket: str = ""
    s3_endpoint_url: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_from: str = "noreply@reversescope.local"

    # Stuck monitor thresholds (FR-50)
    stuck_probe_repeat_failures: int = 3
    stuck_no_confidence_steps: int = 8
    stuck_budget_warning_ratio: float = 0.80
    stuck_contradiction_threshold: float = 0.50

    # Rate limits (SR-05)
    default_web_rate_limit_rps: float = 2.0


settings = Settings()
