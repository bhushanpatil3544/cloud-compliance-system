# CloudGuard – AI-Powered Cloud Security & Compliance Monitoring Platform

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![Apache Spark](https://img.shields.io/badge/Apache%20Spark-3.4%2B-orange.svg)](https://spark.apache.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-green.svg)](https://fastapi.tiangolo.com/)
[![SQLite](https://img.shields.io/badge/SQLite-3-blue.svg)](https://www.sqlite.org/)
[![Power BI](https://img.shields.io/badge/Power%20BI-Integrated-yellow.svg)](https://powerbi.microsoft.com/)
[![License](https://img.shields.io/badge/License-MIT-brightgreen.svg)](LICENSE)

**CloudGuard** is an enterprise-grade cloud security, risk analysis, and compliance monitoring platform designed to analyze large-scale multi-cloud activity (AWS CloudTrail, VPC Flow Logs, IAM events, S3 access logs) and detect security policy violations and anomalous user behavior. Built using Python, PySpark / Apache Spark, SQLite, FastAPI, Scikit-Learn AI/ML risk scoring models, and Power BI dashboard integration.

---

## Key Features

- **Scalable PySpark Log Ingestion Pipeline**: Ingests, normalizes, and partitions multi-cloud JSON logs (CloudTrail, VPC Flow) into Parquet format.
- **Automated CIS Benchmark Compliance Engine**: Evaluates rule sets covering CIS AWS Foundations Benchmark, NIST SP 800-53, and PCI-DSS 4.0.
  - Root Account Usage Detection
  - Unauthorized IAM Admin Policy Attachment
  - Public S3 Bucket Policy Violations
  - Unrestricted Security Group Port Openings (SSH 22 / RDP 3389)
  - Unencrypted Storage / EBS Volume Provisioning
- **AI/ML Threat & Anomaly Detector**: Scikit-Learn Isolation Forest model identifies anomalous API invocation patterns, privilege abuse, and suspicious IP connections.
- **Dynamic Risk Scoring & Automated Remediation**: Calculates account-level risk scores (0-100) and produces step-by-step remediation procedures.
- **FastAPI REST API Backend**: Asynchronous endpoints for security dashboards, alert status tracking, and triggering ingestion runs.
- **Power BI Dashboard Integration**: Native support for exporting CSV datasets and DirectQuery REST endpoints tailored for Power BI reports.

---

## System Architecture

```
Cloud Activity Logs (CloudTrail / VPC Flow)
                  │
                  ▼
       PySpark Processing Pipeline ──► Parquet Partitions
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
 CIS Rules Engine    Isolation Forest ML
        │                   │
        └─────────┬─────────┘
                  ▼
        SQLite Database Storage
                  │
                  ▼
         FastAPI REST API ──► Power BI Dashboard
```

---

## Tech Stack

- **Language**: Python 3.9+
- **Big Data Engine**: Apache Spark / PySpark 3.4+
- **Backend API**: FastAPI, Uvicorn, Pydantic
- **Database**: SQLite (SQLAlchemy ORM)
- **Machine Learning**: Scikit-Learn (Isolation Forest), Pandas, NumPy
- **Containerization**: Docker, Docker Compose
- **Reporting**: Power BI Desktop / Service Integration

---

## Quick Start Guide

### 1. Prerequisites
- Python 3.9 or higher
- OpenJDK 17 or Java 8/11 (Required for PySpark)

### 2. Installation

Clone the repository and install dependencies:
```bash
git clone https://github.com/bhushanpatil3544/cloud-compliance-system.git
cd cloud-compliance-system

python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

pip install -r requirements.txt
```

### 3. Run Sample Data Generator & PySpark Pipeline
Generate synthetic multi-cloud activity logs and run the PySpark compliance engine:
```bash
python scripts/run_pipeline.py
```

### 4. Start FastAPI REST Backend Server
Launch the REST API server:
```bash
python scripts/start_api.py
```
Open your browser and navigate to:
- Interactive API Documentation (Swagger UI): `http://127.0.0.1:8000/docs`
- Alternative API Spec (ReDoc): `http://127.0.0.1:8000/redoc`

---

## Running Automated Tests

Execute the full suite of unit and integration tests:
```bash
pytest tests/ -v
```

---

## Power BI Dashboard Integration

1. Run the pipeline script `python scripts/run_pipeline.py` to produce Power BI datasets.
2. Datasets are automatically created in `data/processed/`:
   - `powerbi_security_alerts.csv`
   - `powerbi_compliance_scores.csv`
   - `powerbi_ai_anomalies.csv`
3. Follow the step-by-step setup guide in [`docs/powerbi_setup.md`](docs/powerbi_setup.md) to import data into Power BI Desktop.

---

## Docker Deployment

Build and launch the CloudGuard platform container using Docker Compose:
```bash
docker-compose up --build
```
The REST API will be accessible at `http://localhost:8000`.

---

## Documentation

- [System Architecture](docs/architecture.md)
- [FastAPI REST API Reference](docs/api_reference.md)
- [Power BI Integration Guide](docs/powerbi_setup.md)

---

## License

This project is open-source and available under the [MIT License](LICENSE).
