# CloudGuard System Architecture

## Architecture Overview

**CloudGuard** is an AI-powered multi-cloud security compliance and threat detection platform. It ingests enterprise-scale CloudTrail API activity logs and VPC Flow logs, evaluates them against CIS AWS Foundations Benchmarks using **PySpark / Apache Spark**, runs **Isolation Forest ML models** for behavior anomaly detection, serves findings via a **FastAPI REST API**, and exports direct data models for **Power BI**.

```mermaid
graph TD
    A[AWS CloudTrail / VPC Flow Logs] -->|JSON Stream| B[PySpark Log Ingestion]
    B -->|Parquet DataFrames| C[PySpark SQL Compliance Engine]
    B -->|Feature Vectors| D[Scikit-Learn Isolation Forest ML]
    C -->|Rule Violations & Severity| E[SQLite Metadata Store]
    D -->|Behavior Anomalies| E
    E --> F[FastAPI REST API Backend]
    F --> G[Power BI Executive Dashboard]
    F --> H[SecOps REST Ingestion & Remediation]
```

## Core Modules & Data Flow

1. **Synthetic Cloud Log Generator (`src/data_generator/`)**
   - Generates realistic AWS CloudTrail API events and network flow logs embedded with CIS policy violations (Root Console Access, Open SSH 22, S3 Public Bucket policies, IAM privilege escalation).

2. **Distributed PySpark Pipeline (`src/pipeline/`)**
   - Normalizes nested JSON fields into strongly typed PySpark DataFrames.
   - Evaluates compliance rules concurrently across millions of log records.
   - Saves processed datasets to Parquet partitions (`data/processed/`).

3. **AI Anomaly Detection Engine (`src/ai/`)**
   - Extracts multidimensional user activity vectors (API invocation frequency, user identity types, time-of-day, sensitive action flags).
   - Trains an Isolation Forest unsupervised model to isolate unauthorized access patterns and zero-day threat vectors.
   - Generates account-level composite risk scores (0-100) and step-by-step remediation procedures.

4. **FastAPI REST API (`src/api/`)**
   - High-performance asynchronous REST endpoints providing real-time compliance posture, alert filtering, status management, and AI remediation advice.

5. **Power BI Direct Integration (`src/powerbi/`)**
   - Exports flattened CSV tables and REST schemas customized for Power BI Import and DirectQuery modes.
