# Power BI Integration & Dashboard Setup Guide

CloudGuard provides native support for connecting **Power BI Desktop** and **Power BI Service** to monitor cloud security posture and compliance metrics.

---

## Connection Options

### Option A: Importing CSV Datasets (Recommended for Offline/Desktop)

1. Run the pipeline script to produce Power BI CSV datasets:
   ```bash
   python scripts/run_pipeline.py
   ```
2. Open **Power BI Desktop**.
3. Select **Get Data -> Text/CSV**.
4. Import the following files from `data/processed/`:
   - `powerbi_security_alerts.csv`
   - `powerbi_compliance_scores.csv`
   - `powerbi_ai_anomalies.csv`
5. In Model View, set up the relationship:
   - `SecurityAlerts[AccountID]` -> `ComplianceScores[AccountID]` (Many-to-One).

---

## Recommended Visual Layout

1. **Executive Scorecards**:
   - Card Visual: Overall Compliance Percentage (`AVERAGE(ComplianceScores[CompliancePercentage])`).
   - Card Visual: Total Critical Alerts (`CALCULATE(COUNT(SecurityAlerts[AlertID]), SecurityAlerts[Severity] = "CRITICAL")`).
2. **Compliance Framework Gauge**:
   - Radial Gauge: Target 100%, Actual % from `ComplianceScores[CompliancePercentage]`.
3. **Alerts by Severity & Status**:
   - Stacked Bar Chart: Axis = Severity, Legend = Status, Value = Count of AlertID.
4. **Risk Score Heatmap**:
   - Table Visual: AccountID, RiskScore, RiskLevel, Open Alerts Count.
