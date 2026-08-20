import pytest
from src.data_generator.cloud_event_generator import CloudEventGenerator


def test_cloud_event_generator():
    generator = CloudEventGenerator()
    events = generator.generate_cloudtrail_events(num_events=20)
    assert len(events) == 20
    assert "eventID" in events[0]
    assert "eventSource" in events[0]
    assert "userIdentity" in events[0]


def test_vpc_flow_log_generator():
    generator = CloudEventGenerator()
    vpc_logs = generator.generate_vpc_flow_logs(num_logs=15)
    assert len(vpc_logs) == 15
    assert "srcAddr" in vpc_logs[0]
    assert "dstPort" in vpc_logs[0]
    assert "action" in vpc_logs[0]
