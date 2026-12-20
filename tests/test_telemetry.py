"""Check the in-memory collector using synthetic records."""

from moonmcp.telemetry.collector import TelemetryCollector


def test_request_and_finding_statistics():
    collector = TelemetryCollector()
    for i, status in enumerate((200, 200, 401, 403, 500)):
        collector.record_request("GET", f"https://project.test/items/{i}", status, 0.12)

    collector.record_finding("high", "first")
    collector.record_finding("critical", "second")
    assert collector.get_stats() == {
        "requests_total": 5,
        "requests_per_min": 5,
        "findings_by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
        "error_rate": 0.6,
        "avg_response_time": 0.12,
        "endpoints_tested": 5,
        "coverage_pct": 0.0,
    }

    collector.set_endpoints_discovered(10)
    assert collector.get_stats()["coverage_pct"] == 50.0


def test_timeline_preserves_event_order():
    collector = TelemetryCollector()
    collector.record_request("GET", "https://project.test/items", 200, 0.12)
    collector.record_finding("info", "note")
    collector.record_agent_status("worker-1", "worker", "running")
    collector.record_agent_status("worker-1", "worker", "completed")

    events = collector.get_timeline(minutes=1)
    assert [event["kind"] for event in events] == [
        "request", "finding", "agent_status_change", "agent_status_change",
    ]
    assert events[-1]["detail"]["status"] == "completed"


def test_timeline_is_bounded_and_eviction_preserves_total():
    collector = TelemetryCollector(ring_size=3)
    for i in range(5):
        collector.record_request("GET", f"https://project.test/items/{i}", 200, 0.12)

    assert len(collector.get_timeline(minutes=1)) == 3
    assert collector.get_stats()["requests_total"] == 5
