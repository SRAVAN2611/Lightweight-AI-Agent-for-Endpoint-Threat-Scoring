from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.routes import LightweightAIAgent, router
from backend.api.websocket import register_websocket
from backend.utils.logger import SecurityLogger


PROJECT_ROOT = Path(__file__).resolve().parents[2]


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger = SecurityLogger(
        json_path=PROJECT_ROOT / "logs" / "threat_logs.json",
        sqlite_path=PROJECT_ROOT / "backend" / "database" / "logs.db",
    )
    orchestrator = LightweightAIAgent(logger=logger)
    app.state.orchestrator = orchestrator
    await orchestrator.start()
    try:
        yield
    finally:
        await orchestrator.shutdown()


app = FastAPI(
    title="Lightweight AI Agent for Endpoint Threat Scoring",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
register_websocket(app)
