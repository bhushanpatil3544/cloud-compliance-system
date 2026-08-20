from pathlib import Path
from typing import Dict
import pandas as pd
from config.settings import DATA_DIR
from src.common.db import SessionLocal
from src.common.models import SecurityAlertModel, ComplianceScoreModel, AnomalousEventModel
from src.common.utils import logger


def export_powerbi_csv_tables(output_dir: Path = DATA_DIR / "processed") -> Dict[str, Path]:
    """
    Exports SQLite tables into optimized CSV datasets formatted specifically for Power BI Desktop data modeling.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    db = SessionLocal()

    try:
        # 1. Security Alerts Table
        alerts = db.query(SecurityAlertModel).all()
        alerts_data = [
            {
                "AlertID": a.alert_id,
                "RuleID": a.rule_id,
                "AccountID": a.account_id,
                "Region": a.region,
                "ResourceID": a.resource_id,
                "UserIdentity": a.user_identity,
                "EventName": a.event_name,
                "EventSource": a.event_source,
                "Severity": a.severity,
                "Status": a.status,
                "RiskScore": a.risk_score,
                "Details": a.details,
                "Timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "Remediation": a.remediation
            }
            for a in alerts
        ]
        df_alerts = pd.DataFrame(alerts_data)
        alerts_path = output_dir / "powerbi_security_alerts.csv"
        df_alerts.to_csv(alerts_path, index=False)

        # 2. Framework Compliance Scores Table
        scores = db.query(ComplianceScoreModel).all()
        scores_data = [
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
        df_scores = pd.DataFrame(scores_data)
        scores_path = output_dir / "powerbi_compliance_scores.csv"
        df_scores.to_csv(scores_path, index=False)

        # 3. AI Anomalies Table
        anomalies = db.query(AnomalousEventModel).all()
        anom_data = [
            {
                "EventID": an.event_id,
                "AccountID": an.account_id,
                "UserIdentity": an.user_identity,
                "SourceIP": an.source_ip,
                "EventName": an.event_name,
                "AnomalyScore": an.anomaly_score,
                "Description": an.description,
                "Timestamp": an.timestamp.isoformat() if an.timestamp else None
            }
            for an in anomalies
        ]
        df_anom = pd.DataFrame(anom_data)
        anom_path = output_dir / "powerbi_ai_anomalies.csv"
        df_anom.to_csv(anom_path, index=False)

        logger.info(f"Power BI datasets successfully exported to {output_dir}")

        return {
            "alerts_csv": alerts_path,
            "compliance_csv": scores_path,
            "anomalies_csv": anom_path
        }
    finally:
        db.close()


if __name__ == "__main__":
    export_powerbi_csv_tables()
