from fastapi.testclient import TestClient
from src.common.db import init_db
from src.common.utils import seed_compliance_rules
from src.api.main import app

init_db()
seed_compliance_rules()

client = TestClient(app)




def test_health_check_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "HEALTHY"


def test_dashboard_ui_endpoint():
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "CloudGuard" in response.text



def test_compliance_rules_endpoint():
    response = client.get("/api/v1/compliance/rules")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    assert "rule_id" in data[0]


def test_alerts_endpoint():
    response = client.get("/api/v1/alerts")
    assert response.status_code == 200
    data = response.json()
    assert "alerts" in data
    assert "total_alerts" in data


def test_analytics_dashboard():
    response = client.get("/api/v1/analytics/dashboard")
    assert response.status_code == 200
    data = response.json()
    assert "summary" in data
    assert "account_risks" in data


def test_ai_remediation_endpoint():
    response = client.get("/api/v1/ai/remediation?rule_id=CIS-AWS-2.1&resource_id=my-bucket")
    assert response.status_code == 200
    data = response.json()
    assert data["rule_id"] == "CIS-AWS-2.1"
    assert "ai_guidance" in data
