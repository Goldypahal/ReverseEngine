from contextlib import asynccontextmanager
import json
import logging
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import DEFAULT_JWT_SECRET, settings
from app.db.session import init_db
from app.engine.agent import resume_running_investigations


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(
            {
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
                "time": self.formatTime(record),
            }
        )


def configure_structured_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("reversescope")
    root.setLevel(logging.INFO)
    if not root.handlers:
        root.addHandler(handler)


def validate_startup_security() -> None:
    if settings.app_env.lower() != "dev":
        if not settings.jwt_secret or settings.jwt_secret == DEFAULT_JWT_SECRET or len(settings.jwt_secret) < 16:
            raise RuntimeError("Refusing to start outside dev mode with default or weak JWT_SECRET")


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_structured_logging()
    validate_startup_security()
    await init_db()
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        await resume_running_investigations()
    yield


app = FastAPI(
    title="ReverseScope API",
    version="0.1.0",
    description="Human-in-the-Loop Reverse Engineering Co-pilot",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(router)


@app.get("/health")
async def health():
    return {"status": "ok"}
