import os
import sys
from pyspark.sql import SparkSession
from config.settings import SPARK_APP_NAME, SPARK_MASTER


def get_spark_session(app_name: str = SPARK_APP_NAME) -> SparkSession:
    """
    Builds and returns a PySpark SparkSession configured for scalable local or cluster execution.
    """
    os.environ["PYSPARK_PYTHON"] = sys.executable
    os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable

    builder = (

        SparkSession.builder
        .appName(app_name)
        .master(SPARK_MASTER)
        .config("spark.driver.memory", "2g")
        .config("spark.sql.shuffle.partitions", "4")
        .config("spark.sql.execution.arrow.pyspark.enabled", "true")
        .config("spark.ui.enabled", "false")  # Disable web UI in headless mode
    )

    spark = builder.getOrCreate()
    spark.sparkContext.setLogLevel("WARN")
    return spark
