import pytest
from src.ai.anomaly_detector import AnomalyDetector
from src.ai.risk_scorer import RiskScorer


def test_anomaly_detector():
    sample_events = [
        {"user_type": "Root", "event_source": "aws.cloudtrail", "event_name": "ConsoleLogin", "timestamp": "2026-08-20T10:00:00Z", "source_ip": "192.168.1.1", "account_id": "123456789012", "user_name": "root"},
        {"user_type": "IAMUser", "event_source": "aws.s3", "event_name": "GetObject", "timestamp": "2026-08-20T10:01:00Z", "source_ip": "10.0.0.1", "account_id": "123456789012", "user_name": "alice"},
        {"user_type": "IAMUser", "event_source": "aws.s3", "event_name": "GetObject", "timestamp": "2026-08-20T10:02:00Z", "source_ip": "10.0.0.1", "account_id": "123456789012", "user_name": "alice"},
        {"user_type": "IAMUser", "event_source": "aws.iam", "event_name": "AttachUserPolicy", "timestamp": "2026-08-20T10:03:00Z", "source_ip": "45.33.21.11", "account_id": "123456789012", "user_name": "attacker"},
        {"user_type": "IAMUser", "event_source": "aws.s3", "event_name": "PutBucketAcl", "timestamp": "2026-08-20T10:04:00Z", "source_ip": "45.33.21.11", "account_id": "123456789012", "user_name": "attacker"},
        {"user_type": "IAMUser", "event_source": "aws.s3", "event_name": "GetObject", "timestamp": "2026-08-20T10:05:00Z", "source_ip": "10.0.0.1", "account_id": "123456789012", "user_name": "alice"},
    ]

    detector = AnomalyDetector(contamination=0.2)
    anomalies = detector.detect_cloudtrail_anomalies(sample_events)
    assert isinstance(anomalies, list)


def test_risk_scorer():
    alerts = [
        {"account_id": "123456789012", "severity": "CRITICAL"},
        {"account_id": "123456789012", "severity": "HIGH"}
    ]
    anomalies = [
        {"account_id": "123456789012"}
    ]

    risk_data = RiskScorer.calculate_account_risk(alerts, anomalies)
    assert "accounts" in risk_data
    assert len(risk_data["accounts"]) == 1
    assert risk_data["accounts"][0]["account_id"] == "123456789012"
    assert risk_data["accounts"][0]["risk_score"] > 0.0


def test_remediation_guidance():
    guidance = RiskScorer.get_ai_remediation_guidance("CIS-AWS-1.1", "arn:aws:iam::123:root")
    assert "title" in guidance
    assert "steps" in guidance
    assert len(guidance["steps"]) >= 1
