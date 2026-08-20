from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from src.common.db import get_db
from src.common.models import AnomalousEventModel
from src.ai.risk_scorer import RiskScorer

router = APIRouter(prefix="/api/v1/ai", tags=["AI Security Insights & Remediation"])


@router.get("/anomalies")
def list_ai_anomalies(
    user_identity: Optional[str] = None,
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db)
):
    """Retrieves behavior anomalies detected by the Isolation Forest ML engine."""
    query = db.query(AnomalousEventModel)
    if user_identity:
        query = query.filter(AnomalousEventModel.user_identity == user_identity)

    anomalies = query.order_by(AnomalousEventModel.timestamp.desc()).limit(limit).all()

    return [
        {
            "event_id": a.event_id,
            "account_id": a.account_id,
            "user_identity": a.user_identity,
            "source_ip": a.source_ip,
            "event_name": a.event_name,
            "anomaly_score": a.anomaly_score,
            "description": a.description,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None
        }
        for a in anomalies
    ]


@router.get("/remediation")
def get_ai_remediation(
    rule_id: str = Query(..., description="Compliance Rule ID (e.g. CIS-AWS-1.1)"),
    resource_id: str = Query("UNKNOWN_RESOURCE", description="Target resource ID")
):
    """Generates AI-powered step-by-step remediation advice for security violations."""
    guidance = RiskScorer.get_ai_remediation_guidance(rule_id, resource_id)
    return {
        "rule_id": rule_id,
        "resource_id": resource_id,
        "ai_guidance": guidance
    }
