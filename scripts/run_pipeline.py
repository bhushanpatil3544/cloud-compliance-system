import sys
import time
import uuid
from pathlib import Path

# Add workspace path to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.common.db import init_db
from src.common.utils import seed_compliance_rules, logger
from src.data_generator.cloud_event_generator import CloudEventGenerator
from src.pipeline.spark_session import get_spark_session
from src.pipeline.log_ingestion import LogIngestionPipeline
from src.pipeline.compliance_engine import ComplianceEngine
from src.pipeline.export_results import export_pipeline_results_to_sqlite
from src.ai.anomaly_detector import AnomalyDetector
from src.powerbi.powerbi_data_export import export_powerbi_csv_tables


def main():
    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    start_time = time.time()
    logger.info(f"=== Starting CloudGuard PySpark Pipeline Run: {run_id} ===")

    # 1. Initialize DB & Seed Rules
    init_db()
    seed_compliance_rules()

    # 2. Ensure Sample Logs Exist
    logger.info("Step 1: Generating synthetic cloud activity logs...")
    generator = CloudEventGenerator()
    generator.save_synthetic_data(num_cloudtrail=200, num_vpc=150)

    # 3. Initialize PySpark Session
    logger.info("Step 2: Initializing PySpark engine...")
    spark = get_spark_session()

    # 4. Ingest and Process Raw Data
    logger.info("Step 3: Ingesting raw JSON logs into PySpark DataFrames...")
    ingestion = LogIngestionPipeline(spark)
    df_ct = ingestion.ingest_cloudtrail_logs()
    df_vpc = ingestion.ingest_vpc_flow_logs()

    # Save to Parquet Partitions
    ingestion.save_processed_parquet(df_ct, df_vpc)

    # 5. Execute Compliance Engine Rules
    logger.info("Step 4: Running compliance rule evaluation engine...")
    engine = ComplianceEngine(spark)
    ct_alerts = engine.evaluate_cloudtrail_compliance(df_ct)
    vpc_alerts = engine.evaluate_vpc_flow_anomalies(df_vpc)

    all_alerts = ct_alerts + vpc_alerts
    scores = engine.calculate_framework_compliance(len(engine.rules), all_alerts)

    # 6. Execute AI ML Anomaly Detection
    logger.info("Step 5: Training Isolation Forest model for ML anomaly detection...")
    ct_events_list = [r.asDict() for r in df_ct.collect()] if not df_ct.rdd.isEmpty() else []
    detector = AnomalyDetector()
    anomalies = detector.detect_cloudtrail_anomalies(ct_events_list)

    # 7. Persist Results into SQLite Database
    logger.info("Step 6: Exporting alert findings and framework scores to SQLite...")
    duration = round(time.time() - start_time, 2)
    total_records = len(ct_events_list) + (df_vpc.count() if not df_vpc.rdd.isEmpty() else 0)

    export_pipeline_results_to_sqlite(
        run_id=run_id,
        alerts=all_alerts,
        scores=scores,
        anomalies=anomalies,
        records_processed=total_records,
        duration_seconds=duration
    )

    # 8. Export Power BI CSV Datasets
    logger.info("Step 7: Exporting Power BI dataset CSVs...")
    export_powerbi_csv_tables()

    logger.info(f"=== Pipeline Run {run_id} Completed Successfully in {duration}s ===")
    logger.info(f"Summary: Processed {total_records} records | Generated {len(all_alerts)} alerts | Detected {len(anomalies)} anomalies")


if __name__ == "__main__":
    main()
