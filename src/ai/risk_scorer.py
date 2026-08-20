from typing import List, Dict, Any


class RiskScorer:
    """Calculates risk ratings and automated remediation advice for accounts and cloud resources."""

    @staticmethod
    def calculate_account_risk(alerts: List[Dict[str, Any]], anomalies: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Computes aggregate risk metrics per account."""
        severity_weights = {
            "CRITICAL": 25.0,
            "HIGH": 15.0,
            "MEDIUM": 8.0,
            "LOW": 3.0
        }

        account_scores: Dict[str, float] = {}
        account_counts: Dict[str, Dict[str, int]] = {}

        for alert in alerts:
            acc = alert["account_id"]
            sev = alert.get("severity", "MEDIUM")
            weight = severity_weights.get(sev, 5.0)

            account_scores[acc] = account_scores.get(acc, 0.0) + weight
            if acc not in account_counts:
                account_counts[acc] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            account_counts[acc][sev] = account_counts[acc].get(sev, 0) + 1

        # Incorporate ML anomaly penalty
        for anom in anomalies:
            acc = anom["account_id"]
            account_scores[acc] = account_scores.get(acc, 0.0) + 10.0

        results = []
        for acc, raw_score in account_scores.items():
            normalized_score = min(100.0, round(raw_score, 1))

            if normalized_score >= 70.0:
                level = "CRITICAL"
                action = "Immediate security team intervention required. Quarantining compromised IAM credentials."
            elif normalized_score >= 40.0:
                level = "HIGH"
                action = "Review active IAM policies and secure publicly exposed S3/Security Groups."
            else:
                level = "LOW"
                action = "Standard compliance posture. Maintain regular audit schedule."

            results.append({
                "account_id": acc,
                "risk_score": normalized_score,
                "risk_level": level,
                "alert_counts": account_counts.get(acc, {}),
                "recommended_action": action
            })

        return {"accounts": results}

    @staticmethod
    def get_ai_remediation_guidance(rule_id: str, resource_id: str) -> Dict[str, str]:
        """Provides AI-guided step-by-step remediation instructions for compliance violations."""
        guidance_database = {
            "CIS-AWS-1.1": {
                "title": "Root User Activity Violation",
                "summary": "Root credentials were used to execute API calls.",
                "steps": [
                    "1. Delete all root user access keys in AWS IAM Console.",
                    "2. Enable Multi-Factor Authentication (MFA) on the root account.",
                    "3. Create individual IAM users or IAM Identity Center roles for daily admin tasks."
                ]
            },
            "CIS-AWS-1.2": {
                "title": "Unauthorized IAM Privilege Escalation",
                "summary": "Full admin policy attached without security baseline check.",
                "steps": [
                    "1. Detach AdministratorAccess policy from the user/role.",
                    "2. Attach a granular, least-privilege IAM policy.",
                    "3. Implement IAM Permission Boundaries to restrict max allowed permissions."
                ]
            },
            "CIS-AWS-2.1": {
                "title": "S3 Public Bucket Access",
                "summary": "S3 bucket is publicly accessible over the internet.",
                "steps": [
                    "1. Turn on 'Block all public access' setting for S3 bucket.",
                    "2. Update Bucket Policy to enforce AWS:SourceVpc condition.",
                    "3. Ensure S3 Server-Side Encryption (SSE-KMS) is active."
                ]
            },
            "CIS-AWS-3.1": {
                "title": "Open SSH/RDP Ingress",
                "summary": "Security group allows port 22 or 3389 from 0.0.0.0/0.",
                "steps": [
                    "1. Remove inbound rule permitting 0.0.0.0/0 on port 22/3389.",
                    "2. Add specific corporate IP ranges (/32) to allowed ingress list.",
                    "3. Replace direct SSH/RDP with AWS SSM Session Manager."
                ]
            }
        }

        default_guidance = {
            "title": "General Security Compliance Fix",
            "summary": f"Policy violation detected for resource {resource_id}.",
            "steps": [
                "1. Audit resource configuration in AWS Management Console.",
                "2. Apply standard CIS AWS Foundations Benchmark controls.",
                "3. Re-scan environment via CloudGuard Ingestion API."
            ]
        }

        return guidance_database.get(rule_id, default_guidance)
