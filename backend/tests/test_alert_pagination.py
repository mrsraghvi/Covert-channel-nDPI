from __future__ import annotations

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy.dialects import postgresql

from app import main


class FakeResult:
    def __init__(self, rows):
        self.rows = rows

    def all(self):
        return self.rows

    def scalars(self):
        return self


class FakeSession:
    def __init__(self, rows):
        self.rows = rows
        self.statement = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    async def execute(self, statement):
        self.statement = statement
        return FakeResult(self.rows)


class AlertPaginationTests(unittest.IsolatedAsyncioTestCase):
    async def test_confidence_filter_is_in_query_before_paginated_result(self):
        older_high_alert = SimpleNamespace(
            id=10,
            flow_id=20,
            covert_type="DNS",
            stat_score=0.8,
            ml_score=0.0,
            final_score=0.48,
            confidence="HIGH",
            reason="DNS anomaly",
            recommendation="Review DNS activity",
            acknowledged=False,
            created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        session = FakeSession([(older_high_alert, "192.0.2.10", "198.51.100.10")])

        with patch("app.main.AsyncSessionLocal", return_value=session):
            alerts = await main.get_alerts(
                min_confidence="HIGH",
                covert_type="DNS",
                limit=1,
                offset=1,
            )

        self.assertEqual([alert.id for alert in alerts], [10])
        compiled = session.statement.compile(dialect=postgresql.dialect())
        sql = str(compiled).upper()
        self.assertIn("CASE WHEN", sql)
        self.assertIn("WHERE", sql)
        self.assertLess(sql.index("WHERE"), sql.index("LIMIT"))
        self.assertLess(sql.index("LIMIT"), sql.index("OFFSET"))
        self.assertIn("ORDER BY ALERTS.CREATED_AT DESC, ALERTS.ID DESC", sql)
        self.assertIn("HIGH", compiled.params.values())
        self.assertEqual(list(compiled.params.values())[-2:], [1, 1])

    async def test_flow_cursor_returns_ascending_ids_after_cursor(self):
        flow = SimpleNamespace(
            id=11, flow_uid=101, src_ip="192.0.2.10", src_port=1234,
            dst_ip="198.51.100.10", dst_port=443, l4_proto="TCP",
            ndpi_protocol="TLS", packets=3, bytes=300, duration_ms=20,
            iat_mean=1.0, iat_cv=0.5, payload_entropy=3.0, dns_query=None,
            dns_entropy=None, http_host=None, covert_flags=0, anomaly_score=0.1,
            is_covert=False, blocked=False, created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        session = FakeSession([flow])

        with patch("app.main.AsyncSessionLocal", return_value=session):
            flows = await main.get_flows(limit=1000, after_id=10)

        self.assertEqual([item.id for item in flows], [11])
        compiled = session.statement.compile(dialect=postgresql.dialect())
        sql = str(compiled).upper()
        self.assertIn("FLOWS.ID >", sql)
        self.assertIn("ORDER BY FLOWS.ID ASC", sql)
        self.assertNotIn("OFFSET", sql)
        self.assertEqual(compiled.params["id_1"], 10)

    async def test_alert_cursor_returns_ascending_ids_without_page_offset(self):
        alert = SimpleNamespace(
            id=12, flow_id=20, covert_type="DNS", stat_score=0.8, ml_score=0.0,
            final_score=0.48, confidence="HIGH", reason="DNS anomaly",
            recommendation="Review DNS activity", acknowledged=False,
            created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        session = FakeSession([(alert, "192.0.2.10", "198.51.100.10")])

        with patch("app.main.AsyncSessionLocal", return_value=session):
            alerts = await main.get_alerts(limit=1000, offset=0, after_id=11)

        self.assertEqual([item.id for item in alerts], [12])
        compiled = session.statement.compile(dialect=postgresql.dialect())
        sql = str(compiled).upper()
        self.assertIn("ALERTS.ID >", sql)
        self.assertIn("ORDER BY ALERTS.ID ASC", sql)
        self.assertNotIn("OFFSET", sql)
        self.assertEqual(compiled.params["id_1"], 11)


if __name__ == "__main__":
    unittest.main()
