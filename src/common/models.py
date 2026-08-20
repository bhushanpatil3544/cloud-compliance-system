from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean, ForeignKey
from src.common.db import Base


class ComplianceRuleModel(Base):
    __tablename__ = "compliance_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(50), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False)
    category = Column(String(100), nullable=False)
    framework = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    description = Column(Text, nullable=True)
    event_source = Column(String(100), nullable=False)
    event_name_pattern = Column(String(255), nullable=False)
    user_identity_pattern = Column(String(255), nullable=False)
    remediation = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)


class SecurityAlertModel(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(100), unique=True, index=True, nullable=False)
    rule_id = Column(String(50), ForeignKey("compliance_rules.rule_id"), nullable=False)
    account_id = Column(String(50), nullable=False, index=True)
    region = Column(String(50), nullable=False)
    resource_id = Column(String(255), nullable=False)
    user_identity = Column(String(255), nullable=False)
    event_name = Column(String(100), nullable=False)
    event_source = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False, index=True)
    status = Column(String(20), default="OPEN", index=True)  # OPEN, IN_PROGRESS, RESOLVED, IGNORED
    risk_score = Column(Float, default=50.0)
    details = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    remediation = Column(Text, nullable=True)


class ComplianceScoreModel(Base):
    __tablename__ = "compliance_scores"

    id = Column(Integer, primary_key=True, index=True)
    framework = Column(String(50), nullable=False, index=True)
    account_id = Column(String(50), nullable=False, index=True)
    total_checks = Column(Integer, nullable=False)
    passed_checks = Column(Integer, nullable=False)
    failed_checks = Column(Integer, nullable=False)
    compliance_percentage = Column(Float, nullable=False)
    evaluated_at = Column(DateTime, default=datetime.utcnow, index=True)


class AnomalousEventModel(Base):
    __tablename__ = "anomalous_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(100), unique=True, index=True, nullable=False)
    account_id = Column(String(50), nullable=False)
    user_identity = Column(String(255), nullable=False)
    source_ip = Column(String(50), nullable=False)
    event_name = Column(String(100), nullable=False)
    anomaly_score = Column(Float, nullable=False)  # Isolation Forest decision score
    is_anomaly = Column(Boolean, default=True)
    description = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)


class PipelineRunModel(Base):
    __tablename__ = "pipeline_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_id = Column(String(100), unique=True, index=True, nullable=False)
    status = Column(String(20), nullable=False)  # SUCCESS, FAILED, RUNNING
    records_processed = Column(Integer, default=0)
    alerts_generated = Column(Integer, default=0)
    anomalies_detected = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
