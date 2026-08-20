from datetime import datetime
from typing import List, Dict, Any
from src.common.db import SessionLocal
from src.common.models import (
    SecurityAlertModel, ComplianceScoreModel, AnomalousEventModel, PipelineRunModel
)
from src.common.utils import logger, seed_compliance_rules


def export_pipeline_results_to_sqlite(
    run_id: str,
    alerts: List[Dict[str, Any]],
    scores: List[Dict[str, Any]],
    anomalies: List[Dict[str, Any]],
    records_processed: int,
    duration_seconds: float
):
    """Saves PySpark pipeline execution results directly into SQLite database."""
    seed_compliance_rules()
    db = SessionLocal()

    try:
        # Save Security Alerts
        for alert_data in alerts:
            # Check if alert ID already exists
            existing = db.query(SecurityAlertModel).filter_by(alert_id=alert_data["alert_id"]).first()
            if not existing:
                alert_obj = SecurityAlertModel(
                    alert_id=alert_data["alert_id"],
                    rule_id=alert_data["rule_id"],
                    account_id=alert_data["account_id"],
                    region=alert_data["region"],
                    resource_id=alert_data["resource_id"],
                    user_identity=alert_data["user_identity"],
                    event_name=alert_data["event_name"],
                    event_source=alert_data["event_source"],
                    severity=alert_data["severity"],
                    status=alert_data.get("status", "OPEN"),
                    risk_score=alert_data.get("risk_score", 50.0),
                    details=alert_data.get("details"),
                    timestamp=alert_data.get("timestamp", datetime.utcnow()),
                    remediation=alert_data.get("remediation")
                )
                db.add(alert_obj)

        # Save Framework Compliance Scores
        for score_data in scores:
            score_obj = ComplianceScoreModel(
                framework=score_data["framework"],
                account_id=score_data["account_id"],
                total_checks=score_data["total_checks"],
                passed_checks=score_data["passed_checks"],
                failed_checks=score_data["failed_checks"],
                compliance_percentage=score_data["compliance_percentage"],
                evaluated_at=score_data.get("evaluated_at", datetime.utcnow())
            )
            db.add(score_obj)

        # Save Anomalous Events
        for anomaly_data in anomalies:
            existing_anom = db.query(AnomalousEventModel).filter_by(event_id=anomaly_data["event_id"]).first()
            if not existing_anom:
                anom_obj = AnomalousEventModel(
                    event_id=anomaly_data["event_id"],
                    account_id=anomaly_data.get("account_id", "123456789012"),
                    user_identity=anomaly_data.get("user_identity", "UNKNOWN"),
                    source_ip=anomaly_data.get("source_ip", "0.0.0.0"),
                    event_name=anomaly_data.get("event_name", "ANOMALY"),
                    anomaly_score=anomaly_data.get("anomaly_score", -0.5),
                    is_anomaly=True,
                    description=anomaly_data.get("description", "ML detected unusual behavioral pattern"),
                    timestamp=anomaly_data.get("timestamp", datetime.utcnow())
                )
                db.add(anom_obj)

        # Log Pipeline Run Metadata
        pipeline_run = PipelineRunModel(
            run_id=run_id,
            status="SUCCESS",
            records_processed=records_processed,
            alerts_generated=len(alerts),
            anomalies_detected=len(anomalies),
            duration_seconds=duration_seconds,
            started_at=datetime.utcnow(),
            completed_at=datetime.utcnow()
        )
        db.add(pipeline_run)

        db.commit()
        logger.info(f"Successfully persisted pipeline run {run_id} results to SQLite database.")

    except Exception as e:
        db.rollback()
        logger.error(f"Error persisting pipeline results to database: {e}")
        raise e
    finally:
        db.close()
