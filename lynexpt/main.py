from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from lynexpt import __version__
from lynexpt.api.assets import router as assets_router
from lynexpt.api.dashboard import router as dashboard_router
from lynexpt.api.findings import router as findings_router
from lynexpt.api.scans import router as scans_router
from lynexpt.api.targets import router as targets_router
from lynexpt.api.web import router as web_router
from lynexpt.core.config import get_settings
from lynexpt.core.database import init_db
from lynexpt.core.logging import configure_logging, get_logger
from lynexpt.core.web_security import LocalAccessMiddleware

settings = get_settings()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.log_level)
    settings.data_directory.mkdir(parents=True, exist_ok=True)
    settings.report_directory.mkdir(parents=True, exist_ok=True)
    await init_db()
    from lynexpt.core.database import async_session_factory
    from lynexpt.orchestration.recovery import recover_interrupted_scans

    recovered = await recover_interrupted_scans(async_session_factory)
    if recovered:
        logger.warning("startup_interrupted_scans", count=recovered)
    logger.info("lynexpt_started", version=__version__, allowed_hosts=settings.allowed_host_list)
    yield
    from lynexpt.core.database import engine

    await engine.dispose()
    logger.info("lynexpt_stopped")


app = FastAPI(
    title="LynexPT",
    description=(
        "AI-assisted security assessment framework for authorized testing. "
        "Local, single-user API: no authentication — do not expose to untrusted networks."
    ),
    version=__version__,
    lifespan=lifespan,
)

app.add_middleware(LocalAccessMiddleware, allowed_hosts=settings.allowed_host_list)

_static_dir = Path(__file__).parent / "static"
if _static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

# API routes
app.include_router(targets_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")
app.include_router(findings_router, prefix="/api/v1")
app.include_router(assets_router, prefix="/api/v1")
app.include_router(dashboard_router, prefix="/api/v1")

# Web UI routes (must come AFTER API routes to avoid /targets collision)
app.include_router(web_router)


@app.get("/health")
async def health():
    return {"status": "ok", "version": __version__, "product": "LynexPT"}
