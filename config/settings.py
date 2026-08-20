import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Database configuration
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
DB_PATH = DATA_DIR / "cloudguard.db"

# Ensure directories exist
RAW_DATA_DIR.mkdir(parents=True, exist_ok=True)
PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DB_PATH}")

# Spark configuration
SPARK_APP_NAME = os.getenv("SPARK_APP_NAME", "CloudGuard-ComplianceEngine")
SPARK_MASTER = os.getenv("SPARK_MASTER", "local[*]")

# Rules configuration file
RULES_FILE = BASE_DIR / "config" / "compliance_rules.json"

# AI ML Anomaly Detection parameters
ANOMALY_CONTAMINATION = float(os.getenv("ANOMALY_CONTAMINATION", "0.08"))
RISK_THRESHOLD_HIGH = 70.0
RISK_THRESHOLD_MEDIUM = 40.0
