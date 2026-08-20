import sys
from pathlib import Path

# Add workspace path to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.data_generator.cloud_event_generator import CloudEventGenerator
from src.common.utils import logger


def main():
    logger.info("Generating synthetic CloudTrail JSON & VPC Flow logs...")
    generator = CloudEventGenerator()
    paths = generator.save_synthetic_data(num_cloudtrail=250, num_vpc=180)
    logger.info(f"Raw log files created successfully:")
    for k, v in paths.items():
        logger.info(f"  - {k}: {v}")


if __name__ == "__main__":
    main()
