from __future__ import annotations

import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wifi_diagnostics_mcp.config import AppConfig
from wifi_diagnostics_mcp.service import WiFiDiagnosticsService
from wifi_diagnostics_mcp.storage import SQLiteRepository
from wifi_diagnostics_mcp.models import SearchFilters, utc_now


class ServiceReparseTests(unittest.TestCase):
    def test_reparse_saved_raw_syslog_recomputes_timestamps_with_timezone(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "wifi.db"
            repository = SQLiteRepository(db_path)
            repository.initialize()
            utc_service = WiFiDiagnosticsService(
                repository,
                AppConfig(
                    db_path=db_path,
                    syslog_timestamp_timezone="UTC",
                ),
            )
            try:
                utc_service.ingest_syslog(
                    (
                        "<131>Cisco-00f8.2c26.6580: *Dot1x_NW_MsgTask_0: Apr 21 09:53:13.456: "
                        "%DOT1X-3-INVALID_REPLAY_CTR: 1x_eapkey.c:458 Invalid replay counter "
                        "from client e2:c9:fa:b6:ff:47 - got 00 00 00 00 00 00 00 02, expected "
                        "00 00 00 00 00 00 00 03"
                    ),
                    sender_ip="198.51.100.200",
                    vendor_override="cisco",
                )
                before = repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )[0].ts
            finally:
                repository.close()

            reparsed_repository = SQLiteRepository(db_path)
            reparsed_repository.initialize()
            jst_service = WiFiDiagnosticsService(
                reparsed_repository,
                AppConfig(
                    db_path=db_path,
                    syslog_timestamp_timezone="Asia/Tokyo",
                ),
            )
            try:
                result = jst_service.reparse_saved_raw_syslog()
                after = reparsed_repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )[0].ts
            finally:
                reparsed_repository.close()

        self.assertEqual(result["raw_records"], 1)
        self.assertEqual(result["reparsed_rows"], 1)
        self.assertEqual(result["parsed_rows"], 1)
        self.assertEqual(result["corrected_timestamps"], 1)
        self.assertEqual(before.isoformat(), "2026-04-21T09:53:13+00:00")
        self.assertEqual(after.isoformat(), "2026-04-21T00:53:13+00:00")
        self.assertEqual(after.tzinfo, UTC)

    def test_reparse_saved_raw_syslog_applies_sender_timezone_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "wifi.db"
            repository = SQLiteRepository(db_path)
            repository.initialize()
            default_service = WiFiDiagnosticsService(
                repository,
                AppConfig(
                    db_path=db_path,
                    syslog_timestamp_timezone="Asia/Tokyo",
                ),
            )
            try:
                default_service.ingest_syslog(
                    (
                        "<6>4326: AP:00f6.6353.1418: *Jul 16 13:18:26.779: "
                        "%DOT11-6-ASSOC: Interface Dot11Radio0, Station 0031.92cb.4e01 "
                        "REAP Associated KEY_MGMT[Open]"
                    ),
                    sender_ip="192.0.2.203",
                    received_at=datetime(2026, 7, 16, 13, 18, 28, tzinfo=UTC),
                    vendor_override="cisco",
                )
                before = repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )[0].ts
            finally:
                repository.close()

            reparsed_repository = SQLiteRepository(db_path)
            reparsed_repository.initialize()
            corrected_service = WiFiDiagnosticsService(
                reparsed_repository,
                AppConfig(
                    db_path=db_path,
                    syslog_timestamp_timezone="Asia/Tokyo",
                    syslog_timestamp_timezone_by_sender={"192.0.2.203": "UTC"},
                ),
            )
            try:
                result = corrected_service.reparse_saved_raw_syslog()
                after = reparsed_repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )[0].ts
            finally:
                reparsed_repository.close()

        self.assertEqual(result["corrected_timestamps"], 1)
        self.assertEqual(before.isoformat(), "2026-07-16T04:18:26+00:00")
        self.assertEqual(after.isoformat(), "2026-07-16T13:18:26+00:00")

    def test_reparse_saved_raw_syslog_collapses_short_window_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "wifi.db"
            repository = SQLiteRepository(db_path)
            repository.initialize()
            service_without_dedup = WiFiDiagnosticsService(
                repository,
                AppConfig(db_path=db_path, syslog_duplicate_window_seconds=0),
            )
            message = (
                "<6>4326: AP:00f6.6353.1418: *Jul 16 13:18:26.779: "
                "%DOT11-6-ASSOC: Interface Dot11Radio0, Station 0031.92cb.4e01 "
                "REAP Associated KEY_MGMT[Open]"
            )
            received_at = datetime(2026, 7, 16, 13, 18, 28, tzinfo=UTC)
            try:
                service_without_dedup.ingest_syslog(
                    message,
                    sender_ip="192.0.2.203",
                    received_at=received_at,
                    vendor_override="cisco",
                )
                service_without_dedup.ingest_syslog(
                    message,
                    sender_ip="192.0.2.203",
                    received_at=received_at + timedelta(milliseconds=5),
                    vendor_override="cisco",
                )
            finally:
                repository.close()

            reparsed_repository = SQLiteRepository(db_path)
            reparsed_repository.initialize()
            deduplicating_service = WiFiDiagnosticsService(
                reparsed_repository,
                AppConfig(db_path=db_path, syslog_duplicate_window_seconds=1),
            )
            try:
                result = deduplicating_service.reparse_saved_raw_syslog()
                raw_records = reparsed_repository.list_raw_syslog()
                events = reparsed_repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )
            finally:
                reparsed_repository.close()

        self.assertEqual(result["raw_records"], 2)
        self.assertEqual(result["reparsed_rows"], 2)
        self.assertEqual(result["parsed_rows"], 1)
        self.assertEqual(result["duplicate_rows"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(
            [record.parse_status for record in raw_records],
            ["parsed", "duplicate"],
        )


class ServiceDeduplicationTests(unittest.TestCase):
    def test_concurrent_duplicate_syslog_preserves_raw_and_normalizes_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "wifi.db"
            repository = SQLiteRepository(db_path)
            repository.initialize()
            service = WiFiDiagnosticsService(
                repository,
                AppConfig(db_path=db_path, syslog_duplicate_window_seconds=1),
            )
            message = (
                "<6>4326: AP:00f6.6353.1418: *Jul 16 13:18:26.779: "
                "%DOT11-6-ASSOC: Interface Dot11Radio0, Station 0031.92cb.4e01 "
                "REAP Associated KEY_MGMT[Open]"
            )
            received_at = datetime(2026, 7, 16, 13, 18, 28, tzinfo=UTC)

            def ingest(offset_ms: int) -> dict[str, object]:
                return service.ingest_syslog(
                    message,
                    sender_ip="192.0.2.203",
                    received_at=received_at + timedelta(milliseconds=offset_ms),
                    vendor_override="cisco",
                )

            try:
                with ThreadPoolExecutor(max_workers=2) as executor:
                    results = list(executor.map(ingest, (0, 5)))
                raw_records = repository.list_raw_syslog()
                events = repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )
            finally:
                repository.close()

        self.assertEqual(len(raw_records), 2)
        self.assertEqual(len(events), 1)
        self.assertEqual(
            sorted(result["parse_status"] for result in results),
            ["duplicate", "parsed"],
        )

    def test_same_message_outside_duplicate_window_is_normalized_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "wifi.db"
            repository = SQLiteRepository(db_path)
            repository.initialize()
            service = WiFiDiagnosticsService(
                repository,
                AppConfig(db_path=db_path, syslog_duplicate_window_seconds=1),
            )
            message = (
                "<6>4326: AP:00f6.6353.1418: *Jul 16 13:18:26.779: "
                "%DOT11-6-ASSOC: Interface Dot11Radio0, Station 0031.92cb.4e01 "
                "REAP Associated KEY_MGMT[Open]"
            )
            received_at = datetime(2026, 7, 16, 13, 18, 28, tzinfo=UTC)
            try:
                first = service.ingest_syslog(
                    message,
                    sender_ip="192.0.2.203",
                    received_at=received_at,
                    vendor_override="cisco",
                )
                second = service.ingest_syslog(
                    message,
                    sender_ip="192.0.2.203",
                    received_at=received_at + timedelta(seconds=2),
                    vendor_override="cisco",
                )
                events = repository.search_events(
                    SearchFilters(since=utc_now().replace(year=2000), limit=10)
                )
            finally:
                repository.close()

        self.assertEqual(first["parse_status"], "parsed")
        self.assertEqual(second["parse_status"], "parsed")
        self.assertEqual(len(events), 2)


class AppConfigTests(unittest.TestCase):
    def test_sender_timezone_mapping_is_loaded_from_json_environment(self) -> None:
        with patch.dict(
            "os.environ",
            {
                "SYSLOG_TIMESTAMP_TIMEZONE": "Asia/Tokyo",
                "SYSLOG_TIMESTAMP_TIMEZONE_BY_SENDER": '{"192.0.2.203":"UTC"}',
                "SYSLOG_DUPLICATE_WINDOW_SECONDS": "0.25",
            },
            clear=True,
        ):
            config = AppConfig.from_env()

        self.assertEqual(
            config.syslog_timestamp_timezone_by_sender,
            {"192.0.2.203": "UTC"},
        )
        self.assertEqual(
            str(config.syslog_timestamp_tzinfo_by_sender["192.0.2.203"]),
            "UTC",
        )
        self.assertEqual(config.syslog_duplicate_window_seconds, 0.25)


if __name__ == "__main__":
    unittest.main()
