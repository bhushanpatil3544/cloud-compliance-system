import time
import uuid
from fastapi import APIRouter, BackgroundTasks, HTTPException
from src.data_generator.cloud_event_generator import CloudEventGenerator
from src.pipeline.spark_session import get_spark_session
from src.pipeline.log_ingestion import LogIngestionPipeline
from src.pipeline.compliance_engine import ComplianceEngine
from src.pipeline.export_results import export_pipeline_results_to_sqlite
from src.ai.anomaly_detector import AnomalyDetector
from src.common.utils import logger

router = APIRouter(prefix="/api/v1/ingestion", tags=["Data Ingestion & Pipeline Execution"])


def execute_pipeline_task(run_id: str, generate_sample: bool = True):
    """Background task function to execute full PySpark pipeline."""
    start_time = time.time()
    logger.info(f"Starting pipeline execution run {run_id}")

    try:
        if generate_sample:
            gen = CloudEventGenerator()
            gen.save_synthetic_data(num_cloudtrail=200, num_vpc=150)

        spark = get_spark_session()
        ingestion = LogIngestionPipeline(spark)

        df_ct = ingestion.ingest_cloudtrail_logs()
        df_vpc = ingestion.ingest_vpc_flow_logs()

        ingestion.save_processed_parquet(df_ct, df_vpc)

        engine = ComplianceEngine(spark)
        ct_alerts = engine.evaluate_cloudtrail_compliance(df_ct)
        vpc_alerts = engine.evaluate_vpc_flow_anomalies(df_vpc)

        all_alerts = ct_alerts + vpc_alerts
        scores = engine.calculate_framework_compliance(len(engine.rules), all_alerts)

        ct_events_list = [r.asDict() for r in df_ct.collect()] if not df_ct.rdd.isEmpty() else []
        detector = AnomalyDetector()
        anomalies = detector.detect_cloudtrail_anomalies(ct_events_list)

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

        logger.info(f"Pipeline run {run_id} finished successfully in {duration} seconds.")

    except Exception as e:
        logger.error(f"Pipeline execution run {run_id} failed: {e}")


@router.post("/run")
def trigger_pipeline_run(background_tasks: BackgroundTasks, generate_sample_data: bool = True):
    """Triggers the PySpark ingestion, compliance rules evaluation, and ML anomaly detector."""
    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    background_tasks.add_task(execute_pipeline_task, run_id, generate_sample_data)

    return {
        "message": "Pipeline execution triggered successfully in background",
        "run_id": run_id,
        "status": "RUNNING"
    }
