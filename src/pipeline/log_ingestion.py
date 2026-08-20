import json
from pathlib import Path
from typing import Tuple
from pyspark.sql import SparkSession, DataFrame
from pyspark.sql import functions as F
from pyspark.sql.types import (
    StructType, StructField, StringType, TimestampType, IntegerType, BooleanType
)
from config.settings import RAW_DATA_DIR, PROCESSED_DATA_DIR
from src.common.utils import logger


class LogIngestionPipeline:
    """Ingests raw multi-cloud JSON logs into PySpark DataFrames and normalizes them for evaluation."""

    def __init__(self, spark: SparkSession):
        self.spark = spark

    def ingest_cloudtrail_logs(self, raw_path: Path = RAW_DATA_DIR / "cloudtrail_raw_logs.json") -> DataFrame:
        """Reads raw CloudTrail JSON logs into a flattened PySpark DataFrame."""
        if not raw_path.exists():
            logger.warning(f"CloudTrail raw file not found at {raw_path}")
            return self.spark.createDataFrame([], schema=self._get_cloudtrail_schema())

        # Read JSON with multiline support
        df_raw = self.spark.read.option("multiline", "true").json(str(raw_path))

        # Explode 'Records' array if top-level key exists
        if "Records" in df_raw.columns:
            df_exploded = df_raw.select(F.explode("Records").alias("record"))
            df_events = df_exploded.select("record.*")
        else:
            df_events = df_raw

        # Flatten nested fields
        df_flat = df_events.select(
            F.col("eventID").alias("event_id"),
            F.to_timestamp(F.col("eventTime")).alias("timestamp"),
            F.col("eventSource").alias("event_source"),
            F.col("eventName").alias("event_name"),
            F.col("awsRegion").alias("region"),
            F.col("sourceIPAddress").alias("source_ip"),
            F.col("recipientAccountId").alias("account_id"),
            F.col("userIdentity.type").alias("user_type"),
            F.col("userIdentity.arn").alias("user_arn"),
            F.col("userIdentity.userName").alias("user_name"),
            F.col("requestParameters.resourceArn").alias("resource_id"),
            F.col("requestParameters.cidrIp").alias("cidr_ip"),
            F.col("requestParameters.port").alias("port"),
            F.col("requestParameters.encrypted").alias("encrypted"),
            F.col("responseElements.status").alias("response_status")
        ).withColumn(
            # Default fallback for resource_id
            "resource_id", F.coalesce(F.col("resource_id"), F.col("user_arn"), F.lit("UNKNOWN_RESOURCE"))
        )

        return df_flat

    def ingest_vpc_flow_logs(self, raw_path: Path = RAW_DATA_DIR / "vpc_flow_logs.json") -> DataFrame:
        """Reads raw VPC Flow logs into a PySpark DataFrame."""
        if not raw_path.exists():
            logger.warning(f"VPC Flow logs raw file not found at {raw_path}")
            return self.spark.createDataFrame([], schema=self._get_vpc_schema())

        df_vpc = self.spark.read.option("multiline", "true").json(str(raw_path))
        
        df_normalized = df_vpc.select(
            F.col("accountId").alias("account_id"),
            F.col("interfaceId").alias("interface_id"),
            F.col("srcAddr").alias("source_ip"),
            F.col("dstAddr").alias("dest_ip"),
            F.col("srcPort").cast("integer").alias("source_port"),
            F.col("dstPort").cast("integer").alias("dest_port"),
            F.col("packets").cast("integer").alias("packets"),
            F.col("bytes").cast("long").alias("bytes_transferred"),
            F.col("action").alias("action"),
            F.to_timestamp(F.from_unixtime(F.col("start"))).alias("timestamp")
        )

        return df_normalized

    def save_processed_parquet(self, df_ct: DataFrame, df_vpc: DataFrame):
        """Saves ingested DataFrames into Parquet partitioned format (or fallback if HADOOP_HOME is unset)."""
        ct_output = PROCESSED_DATA_DIR / "cloudtrail_parquet"
        vpc_output = PROCESSED_DATA_DIR / "vpc_flow_parquet"

        try:
            df_ct.write.mode("overwrite").parquet(str(ct_output))
            df_vpc.write.mode("overwrite").parquet(str(vpc_output))
            logger.info(f"Successfully exported PySpark Parquet datasets to {PROCESSED_DATA_DIR}")
        except Exception as e:
            logger.warning(f"Parquet export skipped due to local Windows Hadoop configuration ({e}). Pipeline continuing in-memory.")


    def _get_cloudtrail_schema(self):
        return StructType([
            StructField("event_id", StringType(), True),
            StructField("timestamp", TimestampType(), True),
            StructField("event_source", StringType(), True),
            StructField("event_name", StringType(), True),
            StructField("region", StringType(), True),
            StructField("source_ip", StringType(), True),
            StructField("account_id", StringType(), True),
            StructField("user_type", StringType(), True),
            StructField("user_arn", StringType(), True),
            StructField("user_name", StringType(), True),
            StructField("resource_id", StringType(), True),
            StructField("cidr_ip", StringType(), True),
            StructField("port", IntegerType(), True),
            StructField("encrypted", BooleanType(), True),
            StructField("response_status", StringType(), True),
        ])

    def _get_vpc_schema(self):
        return StructType([
            StructField("account_id", StringType(), True),
            StructField("interface_id", StringType(), True),
            StructField("source_ip", StringType(), True),
            StructField("dest_ip", StringType(), True),
            StructField("source_port", IntegerType(), True),
            StructField("dest_port", IntegerType(), True),
            StructField("packets", IntegerType(), True),
            StructField("bytes_transferred", IntegerType(), True),
            StructField("action", StringType(), True),
            StructField("timestamp", TimestampType(), True)
        ])
