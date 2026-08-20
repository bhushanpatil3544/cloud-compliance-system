from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from src.common.db import get_db
from src.common.models import (
    SecurityAlertModel, ComplianceScoreModel, PipelineRunModel, AnomalousEventModel
)
from src.ai.risk_scorer import RiskScorer

router = APIRouter(prefix="/api/v1/analytics", tags=["Dashboard & Power BI Analytics"])


@router.get("/dashboard")
def get_dashboard_analytics(db: Session = Depends(get_db)):
    """Returns high-level metric summaries for the CloudGuard executive dashboard."""
    # Alert counts grouped by severity
    severity_counts = (
        db.query(SecurityAlertModel.severity, func.count(SecurityAlertModel.id))
        .group_by(SecurityAlertModel.severity)
        .all()
    )
    sev_dict = {sev: count for sev, count in severity_counts}

    # Latest pipeline run
    latest_run = db.query(PipelineRunModel).order_by(PipelineRunModel.started_at.desc()).first()

    # Total counts
    total_alerts = db.query(SecurityAlertModel).count()
    open_alerts = db.query(SecurityAlertModel).filter(SecurityAlertModel.status == "OPEN").count()
    total_anomalies = db.query(AnomalousEventModel).count()

    # Average compliance
    scores = db.query(ComplianceScoreModel).all()
    avg_compliance = round(sum(s.compliance_percentage for s in scores) / len(scores), 2) if scores else 100.0

    # Risk scoring per account
    all_alerts = [
        {
            "account_id": a.account_id,
            "severity": a.severity
        }
        for a in db.query(SecurityAlertModel).all()
    ]
    all_anomalies = [
        {
            "account_id": an.account_id
        }
        for an in db.query(AnomalousEventModel).all()
    ]
    risk_data = RiskScorer.calculate_account_risk(all_alerts, all_anomalies)

    return {
        "summary": {
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "total_anomalies_detected": total_anomalies,
            "overall_compliance_score": avg_compliance,
            "severity_breakdown": {
                "CRITICAL": sev_dict.get("CRITICAL", 0),
                "HIGH": sev_dict.get("HIGH", 0),
                "MEDIUM": sev_dict.get("MEDIUM", 0),
                "LOW": sev_dict.get("LOW", 0)
            }
        },
        "account_risks": risk_data.get("accounts", []),
        "last_pipeline_run": {
            "run_id": latest_run.run_id if latest_run else None,
            "status": latest_run.status if latest_run else "NEVER_RUN",
            "records_processed": latest_run.records_processed if latest_run else 0,
            "duration_seconds": latest_run.duration_seconds if latest_run else 0.0,
            "completed_at": latest_run.completed_at.isoformat() if latest_run and latest_run.completed_at else None
        }
    }


@router.get("/powerbi")
def get_powerbi_dataset(db: Session = Depends(get_db)):
    """Export endpoint formatted specifically for Power BI data ingestion."""
    alerts = db.query(SecurityAlertModel).all()
    scores = db.query(ComplianceScoreModel).all()

    return {
        "alerts_table": [
            {
                "AlertID": a.alert_id,
                "RuleID": a.rule_id,
                "AccountID": a.account_id,
                "Region": a.region,
                "ResourceID": a.resource_id,
                "UserIdentity": a.user_identity,
                "EventName": a.event_name,
                "Severity": a.severity,
                "Status": a.status,
                "RiskScore": a.risk_score,
                "Timestamp": a.timestamp.isoformat() if a.timestamp else None
            }
            for a in alerts
        ],
        "compliance_table": [
            {
                "Framework": s.framework,
                "AccountID": s.account_id,
                "TotalChecks": s.total_checks,
                "PassedChecks": s.passed_checks,
                "FailedChecks": s.failed_checks,
                "CompliancePercentage": s.compliance_percentage,
                "EvaluatedAt": s.evaluated_at.isoformat() if s.evaluated_at else None
            }
            for s in scores
        ]
    }
