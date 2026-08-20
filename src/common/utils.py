import json
import logging
import uuid
from datetime import datetime
from config.settings import RULES_FILE
from src.common.db import SessionLocal
from src.common.models import ComplianceRuleModel

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("CloudGuard")


def generate_uuid() -> str:
    return str(uuid.uuid4())


def format_iso_timestamp(dt: datetime = None) -> str:
    if dt is None:
        dt = datetime.utcnow()
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def seed_compliance_rules():
    """Seed initial compliance rules into SQLite if not present."""
    if not RULES_FILE.exists():
        logger.warning(f"Rules file not found at {RULES_FILE}")
        return

    with open(RULES_FILE, "r") as f:
        rules_data = json.load(f)

    db = SessionLocal()
    try:
        existing_count = db.query(ComplianceRuleModel).count()
        if existing_count == 0:
            for rule_dict in rules_data:
                rule_obj = ComplianceRuleModel(
                    rule_id=rule_dict["rule_id"],
                    title=rule_dict["title"],
                    category=rule_dict["category"],
                    framework=rule_dict["framework"],
                    severity=rule_dict["severity"],
                    description=rule_dict["description"],
                    event_source=rule_dict["event_source"],
                    event_name_pattern=rule_dict["event_name_pattern"],
                    user_identity_pattern=rule_dict["user_identity_pattern"],
                    remediation=rule_dict["remediation"],
                    is_active=True
                )
                db.add(rule_obj)
            db.commit()
            logger.info(f"Successfully seeded {len(rules_data)} compliance rules into database.")
    except Exception as e:
        db.rollback()
        logger.error(f"Failed to seed compliance rules: {e}")
    finally:
        db.close()
