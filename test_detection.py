from datetime import datetime, timedelta
from logsentry import detect_suspicious

def test_five_failures_within_two_minutes():
    start = datetime(2026, 12, 8, 10, 0, 0)

    records = {
        "192.168.1.99": [
            start,
            start + timedelta(seconds=20),
            start + timedelta(seconds=40),
            start + timedelta(seconds=60),
            start + timedelta(seconds=80)
        ]
    }

    assert "192.168.1.99" in detect_suspicious(records)


def test_failures_spread_over_one_hour():
    start = datetime(2026, 12, 8, 10, 0, 0)

    records = {
        "192.168.1.50": [
            start,
            start + timedelta(minutes=15),
            start + timedelta(minutes=30),
            start + timedelta(minutes=45),
            start + timedelta(minutes=60)
        ]
    }

    assert "192.168.1.50" not in detect_suspicious(records)
