import pytest
from pathlib import Path
from src.data_generator.cloud_event_generator import CloudEventGenerator
from src.pipeline.spark_session import get_spark_session
from src.pipeline.log_ingestion import LogIngestionPipeline
from src.pipeline.compliance_engine import ComplianceEngine


def test_pyspark_pipeline():
    # 1. Generate sample data
    gen = CloudEventGenerator()
    paths = gen.save_synthetic_data(num_cloudtrail=30, num_vpc=20)

    # 2. Init PySpark
    spark = get_spark_session("TestSparkSession")
    ingestion = LogIngestionPipeline(spark)

    df_ct = ingestion.ingest_cloudtrail_logs(paths["cloudtrail"])
    df_vpc = ingestion.ingest_vpc_flow_logs(paths["vpc"])

    assert not df_ct.rdd.isEmpty()
    assert not df_vpc.rdd.isEmpty()

    # 3. Compliance Engine
    engine = ComplianceEngine(spark)
    alerts = engine.evaluate_cloudtrail_compliance(df_ct)
    vpc_alerts = engine.evaluate_vpc_flow_anomalies(df_vpc)

    all_alerts = alerts + vpc_alerts
    assert isinstance(all_alerts, list)
    
    scores = engine.calculate_framework_compliance(len(engine.rules), all_alerts)
    assert len(scores) >= 1
    assert "compliance_percentage" in scores[0]
