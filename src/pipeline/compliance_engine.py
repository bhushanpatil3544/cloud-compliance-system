import json
import uuid
from datetime import datetime
from typing import List, Dict, Any
from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F
from config.settings import RULES_FILE
from src.common.utils import logger


class ComplianceEngine:
    """Evaluates multi-cloud security & compliance rules over PySpark DataFrames."""

    def __init__(self, spark: SparkSession):
        self.spark = spark
        self.rules = self._load_rules()

    def _load_rules(self) -> List[Dict[str, Any]]:
        if not RULES_FILE.exists():
            logger.warning(f"Rules file not found at {RULES_FILE}")
            return []
        with open(RULES_FILE, "r") as f:
            return json.load(f)

    def evaluate_cloudtrail_compliance(self, df_ct: DataFrame) -> List[Dict[str, Any]]:
        """Evaluates CloudTrail activity against configured security rules."""
        if df_ct.rdd.isEmpty():
            return []

        alerts = []
        df_ct.createOrReplaceTempView("cloudtrail_events")

        for rule in self.rules:
            rule_id = rule["rule_id"]
            source = rule["event_source"]
            event_pattern = rule["event_name_pattern"]
            user_pattern = rule["user_identity_pattern"]
            severity = rule["severity"]
            remediation = rule["remediation"]

            # Filter PySpark DataFrame using regex / Spark SQL
            condition = (
                (F.col("event_source") == source) &
                (F.col("event_name").rlike(event_pattern))
            )

            if user_pattern != ".*" and "user_type" in df_ct.columns:
                condition = condition & (F.col("user_type").rlike(user_pattern) | F.col("user_name").rlike(user_pattern))

            # Additional rule-specific filters
            if rule_id == "CIS-AWS-3.1":  # Open Security Group
                condition = condition & (F.col("cidr_ip") == "0.0.0.0/0")
            elif rule_id == "CIS-AWS-5.1":  # Unencrypted Volume
                condition = condition & (F.col("encrypted") == False)

            df_violations = df_ct.filter(condition)
            violations_list = df_violations.collect()

            for row in violations_list:
                row_dict = row.asDict()
                alert = {
                    "alert_id": f"ALT-{uuid.uuid4().hex[:10].upper()}",
                    "rule_id": rule_id,
                    "account_id": row_dict.get("account_id") or "123456789012",
                    "region": row_dict.get("region") or "us-east-1",
                    "resource_id": row_dict.get("resource_id") or "UNKNOWN",
                    "user_identity": row_dict.get("user_arn") or row_dict.get("user_name") or "SYSTEM",
                    "event_name": row_dict.get("event_name"),
                    "event_source": row_dict.get("event_source"),
                    "severity": severity,
                    "status": "OPEN",
                    "risk_score": 90.0 if severity == "CRITICAL" else (70.0 if severity == "HIGH" else 40.0),
                    "details": f"Rule '{rule['title']}' violated by {row_dict.get('user_name')} executing {row_dict.get('event_name')}",
                    "timestamp": row_dict.get("timestamp") or datetime.utcnow(),
                    "remediation": remediation
                }
                alerts.append(alert)

        logger.info(f"Compliance engine generated {len(alerts)} security alerts.")
        return alerts

    def evaluate_vpc_flow_anomalies(self, df_vpc: DataFrame) -> List[Dict[str, Any]]:
        """Identifies network security violations from VPC Flow logs."""
        if df_vpc.rdd.isEmpty():
            return []

        # Find high rejected traffic counts per source IP
        df_rejected = df_vpc.filter(F.col("action") == "REJECT") \
            .groupBy("account_id", "source_ip") \
            .agg(F.count("*").alias("rejected_count"), F.sum("packets").alias("total_packets")) \
            .filter(F.col("rejected_count") >= 3)

        rejected_records = df_rejected.collect()
        alerts = []

        for row in rejected_records:
            r = row.asDict()
            alert = {
                "alert_id": f"ALT-VPC-{uuid.uuid4().hex[:8].upper()}",
                "rule_id": "CIS-AWS-4.1",
                "account_id": r["account_id"],
                "region": "us-east-1",
                "resource_id": f"IP:{r['source_ip']}",
                "user_identity": f"NetworkSource:{r['source_ip']}",
                "event_name": "REJECT",
                "event_source": "aws.vpcflow",
                "severity": "MEDIUM",
                "status": "OPEN",
                "risk_score": 55.0,
                "details": f"Suspicious network scan from IP {r['source_ip']} - {r['rejected_count']} REJECTED connections",
                "timestamp": datetime.utcnow(),
                "remediation": "Investigate source IP address, update Network ACLs or WAF to drop incoming traffic."
            }
            alerts.append(alert)

        return alerts

    def calculate_framework_compliance(self, total_rules: int, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Calculates compliance percentages for frameworks (CIS AWS, NIST, PCI-DSS)."""
        failed_rule_ids = set(a["rule_id"] for a in alerts)
        frameworks = ["CIS AWS Foundations 1.4", "NIST SP 800-53", "PCI-DSS 4.0"]
        accounts = list(set(a["account_id"] for a in alerts) or {"123456789012"})

        scores = []
        for account in accounts:
            for fw in frameworks:
                fw_rules = [r for r in self.rules if r["framework"] == fw or fw == "CIS AWS Foundations 1.4"]
                total = len(fw_rules) or 1
                failed = len([r for r in fw_rules if r["rule_id"] in failed_rule_ids])
                passed = max(0, total - failed)
                percentage = round((passed / total) * 100.0, 2)

                scores.append({
                    "framework": fw,
                    "account_id": account,
                    "total_checks": total,
                    "passed_checks": passed,
                    "failed_checks": failed,
                    "compliance_percentage": percentage,
                    "evaluated_at": datetime.utcnow()
                })

        return scores
