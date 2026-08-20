from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from src.common.db import get_db
from src.common.models import ComplianceScoreModel, ComplianceRuleModel

router = APIRouter(prefix="/api/v1/compliance", tags=["Compliance Score & Rules"])


@router.get("/summary")
def get_compliance_summary(
    framework: Optional[str] = None,
    account_id: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Returns overall framework compliance percentage scores."""
    query = db.query(ComplianceScoreModel)
    if framework:
        query = query.filter(ComplianceScoreModel.framework == framework)
    if account_id:
        query = query.filter(ComplianceScoreModel.account_id == account_id)

    scores = query.order_by(ComplianceScoreModel.evaluated_at.desc()).all()

    if not scores:
        return {
            "overall_compliance_percentage": 100.0,
            "total_evaluations": 0,
            "framework_scores": []
        }

    avg_pct = round(sum(s.compliance_percentage for s in scores) / len(scores), 2)
    total_passed = sum(s.passed_checks for s in scores)
    total_failed = sum(s.failed_checks for s in scores)

    return {
        "overall_compliance_percentage": avg_pct,
        "total_passed_checks": total_passed,
        "total_failed_checks": total_failed,
        "framework_scores": [
            {
                "id": s.id,
                "framework": s.framework,
                "account_id": s.account_id,
                "total_checks": s.total_checks,
                "passed_checks": s.passed_checks,
                "failed_checks": s.failed_checks,
                "compliance_percentage": s.compliance_percentage,
                "evaluated_at": s.evaluated_at.isoformat() if s.evaluated_at else None
            }
            for s in scores
        ]
    }


@router.get("/rules")
def list_compliance_rules(
    category: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Lists configured CIS AWS & cloud compliance security rules."""
    query = db.query(ComplianceRuleModel)
    if category:
        query = query.filter(ComplianceRuleModel.category == category)
    if severity:
        query = query.filter(ComplianceRuleModel.severity == severity)

    rules = query.all()
    return [
        {
            "rule_id": r.rule_id,
            "title": r.title,
            "category": r.category,
            "framework": r.framework,
            "severity": r.severity,
            "description": r.description,
            "remediation": r.remediation,
            "is_active": r.is_active
        }
        for r in rules
    ]
