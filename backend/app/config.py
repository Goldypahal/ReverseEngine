from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "ReverseScope"
    database_url: str = "sqlite+aiosqlite:///./data/reversescope.db"
    artifact_dir: Path = Path("./data/artifacts")
    kits_dir: Path = Path("../kits")

    llm_provider: str = "mock"  # claude | mock
    anthropic_api_key: str = ""
    claude_model: str = "claude-sonnet-4-20250514"

    jwt_secret: str = "reversescope-dev-secret-key-change-me"
    jwt_algorithm: str = "HS256"
    token_expire_minutes: int = 60 * 24

    # Stuck monitor thresholds (FR-50)
    stuck_probe_repeat_failures: int = 3
    stuck_no_confidence_steps: int = 8
    stuck_budget_warning_ratio: float = 0.80
    stuck_contradiction_threshold: float = 0.50

    # Rate limits (SR-05)
    default_web_rate_limit_rps: float = 2.0


settings = Settings()
