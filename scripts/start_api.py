import sys
import uvicorn
from pathlib import Path

# Add workspace path to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.common.db import init_db
from src.common.utils import seed_compliance_rules, logger


def main():
    logger.info("Initializing Database & Compliance Rules...")
    init_db()
    seed_compliance_rules()

    logger.info("Starting CloudGuard FastAPI REST Service on http://127.0.0.1:8000")
    uvicorn.run("src.api.main:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    main()
