import uuid
from datetime import datetime
from typing import List, Dict, Any
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from config.settings import ANOMALY_CONTAMINATION
from src.common.utils import logger


class AnomalyDetector:
    """Isolation Forest based machine learning anomaly detector for cloud activity logs."""

    def __init__(self, contamination: float = ANOMALY_CONTAMINATION):
        self.contamination = contamination
        self.model = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=42
        )

    def detect_cloudtrail_anomalies(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Extracts behavior feature vectors from CloudTrail events and trains an Isolation Forest model to pinpoint unusual activity.
        """
        if not events or len(events) < 5:
            logger.info("Insufficient events for ML anomaly detection training.")
            return []

        df = pd.DataFrame(events)

        # Feature Engineering
        # 1. User identity categorization
        user_types = df["user_type"].astype("category").cat.codes if "user_type" in df.columns else np.zeros(len(df))
        
        # 2. Event source & name encoding
        event_sources = df["event_source"].astype("category").cat.codes if "event_source" in df.columns else np.zeros(len(df))
        event_names = df["event_name"].astype("category").cat.codes if "event_name" in df.columns else np.zeros(len(df))
        
        # 3. Hour of day feature
        timestamps = pd.to_datetime(df["timestamp"])
        hours = timestamps.dt.hour if not timestamps.empty else np.zeros(len(df))
        
        # 4. Sensitive action flag (e.g., Delete, Put, Attach)
        sensitive_flags = df["event_name"].apply(
            lambda x: 1 if any(kw in str(x) for kw in ["Delete", "Put", "Attach", "ConsoleLogin", "Authorize"]) else 0
        )

        features = np.column_stack([user_types, event_sources, event_names, hours, sensitive_flags])

        # Fit Isolation Forest
        self.model.fit(features)
        predictions = self.model.predict(features)  # -1 = anomaly, 1 = normal
        scores = self.model.decision_function(features)  # Lower score = more anomalous

        anomalies = []
        for idx, (pred, score) in enumerate(zip(predictions, scores)):
            if pred == -1:
                row = df.iloc[idx]
                anomalies.append({
                    "event_id": f"ANOM-{uuid.uuid4().hex[:8].upper()}",
                    "account_id": str(row.get("account_id", "123456789012")),
                    "user_identity": str(row.get("user_name", row.get("user_arn", "UNKNOWN"))),
                    "source_ip": str(row.get("source_ip", "0.0.0.0")),
                    "event_name": str(row.get("event_name", "UNKNOWN")),
                    "anomaly_score": round(float(score), 4),
                    "is_anomaly": True,
                    "description": f"Anomalous API activity pattern detected for user {row.get('user_name')} executing {row.get('event_name')} from IP {row.get('source_ip')}",
                    "timestamp": pd.to_datetime(row.get("timestamp")).to_pydatetime() if pd.notnull(row.get("timestamp")) else datetime.utcnow()
                })

        logger.info(f"AI Anomaly Detector identified {len(anomalies)} anomalous activity events.")
        return anomalies
