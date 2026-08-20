import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any
from config.settings import RAW_DATA_DIR

AWS_ACCOUNTS = ["123456789012", "987654321098", "555566667777"]
AWS_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"]

USERS = [
    {"arn": "arn:aws:iam::123456789012:root", "type": "Root", "name": "root"},
    {"arn": "arn:aws:iam::123456789012:user/alice_admin", "type": "IAMUser", "name": "alice_admin"},
    {"arn": "arn:aws:iam::987654321098:user/bob_dev", "type": "IAMUser", "name": "bob_dev"},
    {"arn": "arn:aws:sts::555566667777:assumed-role/EC2AccessRole", "type": "AssumedRole", "name": "EC2AccessRole"},
    {"arn": "arn:aws:iam::123456789012:user/attacker_x", "type": "IAMUser", "name": "attacker_x"},
]

IP_POOL = [
    "192.168.1.100", "10.0.0.45", "54.210.12.34", "18.220.90.11", 
    "203.0.113.195", "198.51.100.44", "45.33.21.11"  # Malicious/external IPs
]


class CloudEventGenerator:
    """Generates synthetic CloudTrail API logs and VPC Flow logs for compliance and threat analysis."""

    def __init__(self, output_dir: Path = RAW_DATA_DIR):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_cloudtrail_events(self, num_events: int = 150) -> List[Dict[str, Any]]:
        events = []
        now = datetime.utcnow()

        event_scenarios = [
            # Normal operations
            {"source": "aws.s3", "name": "GetObject", "resource": "arn:aws:s3:::company-app-logs/file.txt", "user_idx": 1},
            {"source": "aws.ec2", "name": "DescribeInstances", "resource": "arn:aws:ec2:us-east-1:123456789012:instance/*", "user_idx": 2},
            {"source": "aws.dynamodb", "name": "GetItem", "resource": "arn:aws:dynamodb:us-east-1:123456789012:table/Users", "user_idx": 3},
            
            # Security Violations (CIS Benchmark Triggers)
            # Rule 1.1: Root Console Login / API Activity
            {"source": "aws.cloudtrail", "name": "ConsoleLogin", "resource": "arn:aws:iam::123456789012:root", "user_idx": 0},
            
            # Rule 1.2: IAM Policy Escalation
            {"source": "aws.iam", "name": "AttachUserPolicy", "resource": "arn:aws:iam::123456789012:user/attacker_x", "user_idx": 4},
            {"source": "aws.iam", "name": "PutUserPolicy", "resource": "arn:aws:iam::987654321098:user/bob_dev", "user_idx": 4},
            
            # Rule 2.1: S3 Public Access Bucket Policy
            {"source": "aws.s3", "name": "PutBucketAcl", "resource": "arn:aws:s3:::finance-confidential-bucket", "user_idx": 4},
            {"source": "aws.s3", "name": "DeletePublicAccessBlock", "resource": "arn:aws:s3:::customer-pii-data", "user_idx": 2},
            
            # Rule 3.1: Open SSH/RDP Security Group
            {"source": "aws.ec2", "name": "AuthorizeSecurityGroupIngress", "resource": "sg-0123456789abcdef0", "user_idx": 2},
            
            # Rule 5.1: Unencrypted Storage Provisioning
            {"source": "aws.ec2", "name": "CreateVolume", "resource": "vol-0987654321fedcba0", "user_idx": 1},
        ]

        for i in range(num_events):
            scenario = random.choice(event_scenarios)
            user = USERS[scenario["user_idx"]]
            account = random.choice(AWS_ACCOUNTS)
            region = random.choice(AWS_REGIONS)
            event_time = now - timedelta(minutes=random.randint(1, 1440))
            ip = random.choice(IP_POOL)

            event = {
                "eventVersion": "1.08",
                "eventID": str(uuid.uuid4()),
                "eventTime": event_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "eventSource": scenario["source"],
                "eventName": scenario["name"],
                "awsRegion": region,
                "sourceIPAddress": ip,
                "userAgent": "aws-cli/2.11.0 Python/3.11.0 Linux/5.15.0",
                "recipientAccountId": account,
                "userIdentity": {
                    "type": user["type"],
                    "arn": user["arn"],
                    "userName": user["name"],
                    "accountId": account
                },
                "requestParameters": {
                    "resourceArn": scenario["resource"],
                    "port": 22 if scenario["name"] == "AuthorizeSecurityGroupIngress" else None,
                    "cidrIp": "0.0.0.0/0" if scenario["name"] == "AuthorizeSecurityGroupIngress" else None,
                    "publicAccessBlock": "false" if "Bucket" in scenario["name"] else None,
                    "encrypted": False if scenario["name"] == "CreateVolume" else True
                },
                "responseElements": {
                    "status": "SUCCESS"
                }
            }
            events.append(event)

        return events

    def generate_vpc_flow_logs(self, num_logs: int = 100) -> List[Dict[str, Any]]:
        vpc_logs = []
        now = datetime.utcnow()

        for _ in range(num_logs):
            action = random.choice(["ACCEPT", "ACCEPT", "ACCEPT", "REJECT", "REJECT"])
            src_ip = random.choice(IP_POOL)
            dest_ip = f"10.0.{random.randint(1, 10)}.{random.randint(1, 254)}"
            dest_port = random.choice([80, 443, 22, 3389, 8080, 5432])
            bytes_transferred = random.randint(64, 500000)
            packets = random.randint(1, 1000)
            log_time = now - timedelta(minutes=random.randint(1, 720))

            log_entry = {
                "version": "2",
                "accountId": random.choice(AWS_ACCOUNTS),
                "interfaceId": f"eni-{uuid.uuid4().hex[:8]}",
                "srcAddr": src_ip,
                "dstAddr": dest_ip,
                "srcPort": random.randint(1024, 65535),
                "dstPort": dest_port,
                "protocol": "6",  # TCP
                "packets": packets,
                "bytes": bytes_transferred,
                "start": int(log_time.timestamp()),
                "end": int((log_time + timedelta(seconds=30)).timestamp()),
                "action": action,
                "logStatus": "OK"
            }
            vpc_logs.append(log_entry)

        return vpc_logs

    def save_synthetic_data(self, num_cloudtrail: int = 200, num_vpc: int = 150) -> Dict[str, Path]:
        cloudtrail_events = self.generate_cloudtrail_events(num_cloudtrail)
        vpc_logs = self.generate_vpc_flow_logs(num_vpc)

        ct_file = self.output_dir / "cloudtrail_raw_logs.json"
        vpc_file = self.output_dir / "vpc_flow_logs.json"

        with open(ct_file, "w") as f:
            json.dump({"Records": cloudtrail_events}, f, indent=2)

        with open(vpc_file, "w") as f:
            json.dump(vpc_logs, f, indent=2)

        return {
            "cloudtrail": ct_file,
            "vpc": vpc_file
        }


if __name__ == "__main__":
    generator = CloudEventGenerator()
    paths = generator.save_synthetic_data()
    print(f"Generated synthetic logs at: {paths}")
