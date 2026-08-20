# CloudGuard FastAPI REST API Reference

The CloudGuard API provides endpoints for monitoring compliance status, listing security alerts, running log ingestion pipelines, and accessing AI remediation advice.

Base URL: `http://localhost:8000`

---

## Endpoints Summary

### 1. Health Check
- `GET /` - Health status and API version.

### 2. Compliance Framework
- `GET /api/v1/compliance/summary`
  - Parameters: `framework` (optional), `account_id` (optional)
  - Returns: Overall compliance percentage, passed/failed check counts, and framework breakdowns.
- `GET /api/v1/compliance/rules`
  - Parameters: `category` (optional), `severity` (optional)
  - Returns: All registered CIS AWS compliance rules.

### 3. Security Alerts
- `GET /api/v1/alerts`
  - Parameters: `severity` (CRITICAL, HIGH, MEDIUM, LOW), `status` (OPEN, IN_PROGRESS, RESOLVED), `limit`, `offset`
  - Returns: Paginated list of detected compliance alerts.
- `GET /api/v1/alerts/{alert_id}`
  - Returns: Detailed information and remediation instructions for a specific alert ID.
- `PATCH /api/v1/alerts/{alert_id}`
  - Body: `{"status": "RESOLVED"}`
  - Returns: Updated alert state.

### 4. Dashboard & Power BI Analytics
- `GET /api/v1/analytics/dashboard`
  - Returns: Executive summary metrics, severity distribution, account risk scores, and last pipeline run details.
- `GET /api/v1/analytics/powerbi`
  - Returns: Normalized JSON datasets optimized for Power BI Web/REST ingestion.

### 5. Data Ingestion & Pipeline
- `POST /api/v1/ingestion/run`
  - Parameters: `generate_sample_data` (boolean, default: true)
  - Returns: Triggers PySpark log processing and ML anomaly detection in the background.

### 6. AI Insights & Remediation
- `GET /api/v1/ai/anomalies`
  - Returns: ML Isolation Forest detected behavior anomalies.
- `GET /api/v1/ai/remediation?rule_id=CIS-AWS-1.1&resource_id=root`
  - Returns: Step-by-step guidance to remediate specific security rule violations.
