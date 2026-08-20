from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from src.common.db import init_db
from src.common.utils import seed_compliance_rules
from src.api.routes import compliance, alerts, analytics, ingestion, ai_insights

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="CloudGuard – AI-Powered Cloud Security & Compliance API",
    description="Enterprise API providing multi-cloud log ingestion, PySpark compliance rules evaluation, ML anomaly detection, and Power BI analytics.",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Enable CORS for Power BI and web dashboards
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.on_event("startup")
def on_startup():
    init_db()
    seed_compliance_rules()


# Include Router Modules
app.include_router(compliance.router)
app.include_router(alerts.router)
app.include_router(analytics.router)
app.include_router(ingestion.router)
app.include_router(ai_insights.router)


@app.get("/", tags=["Dashboard UI"])
@app.get("/dashboard", tags=["Dashboard UI"])
def get_dashboard_ui():
    """Serves the CloudGuard Security & Compliance Monitoring Web Dashboard UI."""
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {
        "service": "CloudGuard Cloud Security & Compliance API",
        "status": "HEALTHY",
        "version": "1.0.0",
        "docs": "/docs"
    }


@app.get("/health", tags=["Health Check"])
def health_check():
    """Returns JSON health status of CloudGuard service."""
    return {
        "service": "CloudGuard Cloud Security & Compliance API",
        "status": "HEALTHY",
        "version": "1.0.0",
        "docs": "/docs"
    }


