from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from src.common.db import init_db
from src.common.utils import seed_compliance_rules
from src.api.routes import compliance, alerts, analytics, ingestion, ai_insights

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


@app.get("/", tags=["Health Check"])
def root_health_check():
    return {
        "service": "CloudGuard Cloud Security & Compliance API",
        "status": "HEALTHY",
        "version": "1.0.0",
        "docs": "/docs"
    }
