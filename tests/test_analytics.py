from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from wifi_diagnostics_mcp.config import AppConfig
from wifi_diagnostics_mcp.models import APMetadata, NormalizedEvent, utc_now
from wifi_diagnostics_mcp.service import WiFiDiagnosticsService
from wifi_diagnostics_mcp.storage import SQLiteRepository


class AnalyticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "wifi.db"
        self.config = AppConfig(db_path=self.db_path, default_lookback_minutes=60)
        self.repository = SQLiteRepository(self.db_path)
        self.repository.initialize()
        self.service = WiFiDiagnosticsService(self.repository, self.config)

        self.service.ingest_sample_logs(str(ROOT / "tests" / "fixtures" / "cisco" / "sample.log"))
        self.service.ingest_sample_logs(str(ROOT / "tests" / "fixtures" / "netgear" / "sample.log"))

    def tearDown(self) -> None:
        self.repository.close()
        self.temp_dir.cleanup()

    def test_wifi_health_counts_problem_categories(self) -> None:
        result = self.service.get_wifi_health(60)
        self.assertGreaterEqual(result["total_events"], 10)
        self.assertGreaterEqual(result["auth_failure_count"], 2)
        self.assertGreaterEqual(result["auth_failure_event_count"], 2)
        self.assertGreaterEqual(result["ap_down_count"], 2)
        self.assertGreaterEqual(result["ap_down_event_count"], 2)
        self.assertTrue(result["top_noisy_aps"])
        self.assertIn("wifi_health_score", result)

    def test_problem_rankings_exclude_successful_events(self) -> None:
        db_path = Path(self.temp_dir.name) / "problem-ranking.db"
        ranking_service = WiFiDiagnosticsService(
            SQLiteRepository(db_path),
            AppConfig(db_path=db_path),
        )
        ranking_service.repository.initialize()
        try:
            now = utc_now()
            for index in range(5):
                ranking_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=now - timedelta(seconds=index),
                        vendor="cisco",
                        device_id="AP-Ranking",
                        ap_name="AP-Ranking",
                        ap_mac="00:f8:2c:26:65:80",
                        client_mac="aa:bb:cc:dd:ee:01",
                        client_ip=None,
                        ssid="ChaCha",
                        band=None,
                        radio=None,
                        channel=None,
                        event_type="client_associated",
                        severity="info",
                        reason_code="associated",
                        message=f"Successful association {index}",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )
            ranking_service.repository.insert_normalized_event(
                NormalizedEvent(
                    ts=now - timedelta(seconds=6),
                    vendor="cisco",
                    device_id="AP-Ranking",
                    ap_name="AP-Ranking",
                    ap_mac="00:f8:2c:26:65:80",
                    client_mac="aa:bb:cc:dd:ee:02",
                    client_ip=None,
                    ssid="ChaCha",
                    band=None,
                    radio=None,
                    channel=None,
                    event_type="auth_failure",
                    severity="error",
                    reason_code="bad_credentials",
                    message="Authentication failed",
                    raw_event_id=None,
                    parser_version="test",
                )
            )

            health = ranking_service.get_wifi_health(60)
            self.assertEqual(
                health["top_noisy_aps"],
                [
                    {
                        "ap_name": "AP-Ranking",
                        "events": 1,
                        "score": 6,
                        "dominant_event_type": "auth_failure",
                    }
                ],
            )
            self.assertEqual(
                health["top_unstable_clients"],
                [
                    {
                        "client_mac": "aa:bb:cc:dd:ee:02",
                        "events": 1,
                        "score": 6,
                        "dominant_event_type": "auth_failure",
                    }
                ],
            )
            self.assertEqual(ranking_service.top_unstable_clients(), health["top_unstable_clients"])
        finally:
            ranking_service.repository.close()

    def test_ap_down_transitions_are_correlated_for_health_but_remain_visible(self) -> None:
        db_path = Path(self.temp_dir.name) / "ap-down-correlation.db"
        correlation_service = WiFiDiagnosticsService(
            SQLiteRepository(db_path),
            AppConfig(db_path=db_path),
        )
        correlation_service.repository.initialize()
        try:
            now = utc_now()
            for index, reason_code in enumerate(
                (
                    "radio_reset:10",
                    "radio_reset:46",
                    "radio_state:down",
                    "radio_state:reset",
                    "radio_state:line_protocol_down",
                )
            ):
                correlation_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=now - timedelta(seconds=10) + timedelta(milliseconds=index * 400),
                        vendor="cisco",
                        device_id="AP:00f6.6353.1418",
                        ap_name="AP-Radio",
                        ap_mac="00:f6:63:53:14:18",
                        client_mac=None,
                        client_ip=None,
                        ssid=None,
                        band="5GHz",
                        radio="Dot11Radio1",
                        channel=None,
                        event_type="ap_down",
                        severity="warning",
                        reason_code=reason_code,
                        message=f"AP radio transition {index}",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )

            health = correlation_service.get_wifi_health(60)
            self.assertEqual(health["total_events"], 5)
            self.assertEqual(health["ap_down_event_count"], 5)
            self.assertEqual(health["ap_down_count"], 1)
            self.assertEqual(health["wifi_health_score"], 78)
            self.assertEqual(
                health["top_noisy_aps"],
                [
                    {
                        "ap_name": "AP-Radio",
                        "events": 1,
                        "score": 22,
                        "dominant_event_type": "ap_down",
                    }
                ],
            )

            ap_status = correlation_service.get_ap_status("AP-Radio", 60)
            self.assertEqual(ap_status["event_counts_by_type"]["ap_down"], 5)
            self.assertEqual(len(ap_status["latest_events"]), 5)
            self.assertEqual(
                len(
                    correlation_service.search_wifi_events(
                        event_type="ap_down", minutes=60, limit=10
                    )["matched_events"]
                ),
                5,
            )

            slowdown = correlation_service.explain_network_slowdown_context(60)
            self.assertEqual(
                slowdown["dominant_issue_categories"],
                [{"event_type": "ap_down", "count": 1}],
            )
        finally:
            correlation_service.repository.close()

    def test_auth_failures_are_correlated_for_health_but_remain_visible(self) -> None:
        db_path = Path(self.temp_dir.name) / "auth-failure-correlation.db"
        correlation_service = WiFiDiagnosticsService(
            SQLiteRepository(db_path),
            AppConfig(db_path=db_path),
        )
        correlation_service.repository.initialize()
        try:
            now = utc_now()
            for index, reason_code in enumerate(
                (
                    "assocreq_proc_failed:max_sta_load_balance_decision_failure",
                    "assocreq_proc_failed:max_sta_load_balance_decision_failure",
                    "invalid_replay_counter",
                    "invalid_replay_counter",
                    "max_eapol_key_retrans",
                )
            ):
                correlation_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=now - timedelta(seconds=10) + timedelta(seconds=index),
                        vendor="cisco",
                        device_id="Cisco-00f8.2c26.6580",
                        ap_name="AP-Auth",
                        ap_mac="00:f8:2c:26:65:80",
                        client_mac="50:14:79:c8:69:55",
                        client_ip=None,
                        ssid="ChaCha",
                        band=None,
                        radio=None,
                        channel=None,
                        event_type="auth_failure",
                        severity="error",
                        reason_code=reason_code,
                        message=f"Authentication transition {index}",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )

            health = correlation_service.get_wifi_health(60)
            self.assertEqual(health["total_events"], 5)
            self.assertEqual(health["auth_failure_event_count"], 5)
            self.assertEqual(health["auth_failure_count"], 1)
            self.assertEqual(health["wifi_health_score"], 94)
            self.assertEqual(health["top_noisy_aps"][0]["events"], 1)
            self.assertEqual(health["top_noisy_aps"][0]["score"], 6)
            self.assertEqual(health["top_unstable_clients"][0]["events"], 1)
            self.assertEqual(correlation_service.top_unstable_clients()[0]["events"], 1)

            self.assertEqual(correlation_service.get_auth_failures(60)["total"], 5)
            ap_status = correlation_service.get_ap_status("AP-Auth", 60)
            self.assertEqual(ap_status["event_counts_by_type"]["auth_failure"], 5)
            self.assertEqual(len(ap_status["latest_events"]), 5)
            self.assertEqual(
                len(
                    correlation_service.search_wifi_events(
                        event_type="auth_failure", minutes=60, limit=10
                    )["matched_events"]
                ),
                5,
            )

            slowdown = correlation_service.explain_network_slowdown_context(60)
            self.assertEqual(
                slowdown["dominant_issue_categories"],
                [{"event_type": "auth_failure", "count": 1}],
            )
        finally:
            correlation_service.repository.close()

    def test_ap_down_correlation_separates_aps_and_incidents(self) -> None:
        db_path = Path(self.temp_dir.name) / "ap-down-separation.db"
        correlation_service = WiFiDiagnosticsService(
            SQLiteRepository(db_path),
            AppConfig(db_path=db_path),
        )
        correlation_service.repository.initialize()
        try:
            now = utc_now()
            for ap_name, offset_seconds in (
                ("AP-One", 0),
                ("AP-Two", 1),
                ("AP-One", 11),
            ):
                correlation_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=now - timedelta(seconds=20) + timedelta(seconds=offset_seconds),
                        vendor="cisco",
                        device_id=ap_name,
                        ap_name=ap_name,
                        ap_mac=None,
                        client_mac=None,
                        client_ip=None,
                        ssid=None,
                        band=None,
                        radio="Dot11Radio1",
                        channel=None,
                        event_type="ap_down",
                        severity="warning",
                        reason_code="radio_state:down",
                        message=f"{ap_name} down",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )

            health = correlation_service.get_wifi_health(60)
            self.assertEqual(health["ap_down_event_count"], 3)
            self.assertEqual(health["ap_down_count"], 3)
            self.assertEqual(health["wifi_health_score"], 34)
        finally:
            correlation_service.repository.close()

    def test_ap_outage_disconnects_remain_visible_without_extra_penalties(self) -> None:
        db_path = Path(self.temp_dir.name) / "ap-outage-disconnects.db"
        correlation_service = WiFiDiagnosticsService(
            SQLiteRepository(db_path),
            AppConfig(db_path=db_path),
        )
        correlation_service.repository.initialize()
        try:
            now = utc_now()
            ap_down_at = now - timedelta(seconds=10)
            correlation_service.repository.insert_normalized_event(
                NormalizedEvent(
                    ts=ap_down_at,
                    vendor="cisco",
                    device_id="AP:00f6.6353.1418",
                    ap_name="AP-Outage",
                    ap_mac="00:f6:63:53:14:18",
                    client_mac=None,
                    client_ip=None,
                    ssid=None,
                    band="2.4GHz",
                    radio="Dot11Radio0",
                    channel=None,
                    event_type="ap_down",
                    severity="warning",
                    reason_code="radio_reset:10",
                    message="Expected radio reset",
                    raw_event_id=None,
                    parser_version="test",
                )
            )
            outage_disconnects = (
                ("client_deauthenticated", "aa:bb:cc:dd:ee:01"),
                ("client_deauthenticated", "aa:bb:cc:dd:ee:02"),
                ("client_deauthenticated", "aa:bb:cc:dd:ee:03"),
                ("client_disassociated", "aa:bb:cc:dd:ee:04"),
                ("client_disassociated", "aa:bb:cc:dd:ee:05"),
            )
            for event_type, client_mac in outage_disconnects:
                correlation_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=ap_down_at - timedelta(seconds=1),
                        vendor="cisco",
                        device_id="AP:00f6.6353.1418",
                        ap_name="AP-Outage",
                        ap_mac="00:f6:63:53:14:18",
                        client_mac=client_mac,
                        client_ip=None,
                        ssid=None,
                        band="2.4GHz",
                        radio="Dot11Radio0",
                        channel=None,
                        event_type=event_type,
                        severity="warning",
                        reason_code="deauthenticating_station",
                        message=f"Outage disconnect {client_mac}",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )
            correlation_service.repository.insert_normalized_event(
                NormalizedEvent(
                    ts=ap_down_at - timedelta(seconds=20),
                    vendor="cisco",
                    device_id="AP:00f6.6353.1418",
                    ap_name="AP-Outage",
                    ap_mac="00:f6:63:53:14:18",
                    client_mac="aa:bb:cc:dd:ee:06",
                    client_ip=None,
                    ssid=None,
                    band="2.4GHz",
                    radio="Dot11Radio0",
                    channel=None,
                    event_type="client_deauthenticated",
                    severity="warning",
                    reason_code="client_left",
                    message="Independent client disconnect",
                    raw_event_id=None,
                    parser_version="test",
                )
            )

            health = correlation_service.get_wifi_health(60)
            self.assertEqual(health["total_events"], 7)
            self.assertEqual(health["ap_down_count"], 1)
            self.assertEqual(health["disassociation_event_count"], 2)
            self.assertEqual(health["disassociation_count"], 0)
            self.assertEqual(health["deauthentication_event_count"], 4)
            self.assertEqual(health["deauthentication_count"], 1)
            self.assertEqual(
                health["ap_outage_related_disconnect_event_count"], 5
            )
            self.assertEqual(health["wifi_health_score"], 73)
            self.assertEqual(
                health["top_unstable_clients"],
                [
                    {
                        "client_mac": "aa:bb:cc:dd:ee:06",
                        "events": 1,
                        "score": 5,
                        "dominant_event_type": "client_deauthenticated",
                    }
                ],
            )

            self.assertEqual(
                correlation_service.get_disconnect_reasons(60)["total"], 6
            )
            ap_status = correlation_service.get_ap_status("AP-Outage", 60)
            self.assertEqual(
                ap_status["event_counts_by_type"]["client_deauthenticated"], 4
            )
            self.assertEqual(
                ap_status["event_counts_by_type"]["client_disassociated"], 2
            )
        finally:
            correlation_service.repository.close()

    def test_compare_windows_returns_delta(self) -> None:
        result = self.service.compare_wifi_windows(60)
        self.assertIn("current", result)
        self.assertIn("previous", result)
        self.assertIn("delta", result)
        self.assertIn("auth_failure_event_change", result["delta"])
        self.assertIn("disassociation_event_change", result["delta"])
        self.assertIn("deauthentication_event_change", result["delta"])
        self.assertIn("ap_down_event_change", result["delta"])
        self.assertIn(
            "ap_outage_related_disconnect_event_change", result["delta"]
        )
        self.assertEqual(result["current"]["total_events"], self.service.get_wifi_health(60)["total_events"])

    def test_network_slowdown_context_is_fact_centered(self) -> None:
        result = self.service.explain_network_slowdown_context(60)
        self.assertIn("wifi_health", result)
        self.assertIn("compare_windows", result)
        self.assertIn("fact_summary", result)
        self.assertTrue(result["dominant_issue_categories"])

    def test_osapi_noise_unknowns_do_not_reduce_health_score(self) -> None:
        noise_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "osapi-noise.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "osapi-noise.db"),
        )
        noise_service.repository.initialize()
        try:
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<133>Cisco-00f8.2c26.6580: *Dot1x_NW_MsgTask_0: {timestamp}.903: "
                "%OSAPI-5-MUTEX_UNLOCK_FAILED: osapi_sem.c:1253 Failed to release a mutual "
                "exclusion object. mutex unlock failed"
            )
            for _ in range(20):
                noise_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = noise_service.get_wifi_health(60)
            self.assertEqual(result["total_events"], 20)
            self.assertEqual(result["wifi_health_score"], 100)
            self.assertEqual(result["auth_failure_count"], 0)
            self.assertEqual(result["top_noisy_aps"], [])
            self.assertEqual(result["top_unstable_clients"], [])
            self.assertNotIn("unknown_wifi_event=", result["interpretation_hint"])
        finally:
            noise_service.repository.close()

    def test_noise_tagged_events_do_not_dominate_top_clients(self) -> None:
        noise_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "cipher-noise.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "cipher-noise.db"),
        )
        noise_service.repository.initialize()
        try:
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<134>Cisco-00f8.2c26.6580: *apfMsConnTask_0: {timestamp}.624: "
                "%APF-6-USE_DEFAULT_CIPHER_SUITE: apf_rsn_utils.c:3136 Using default settings "
                "for Group Management Cipher Suite for mobile 50:14:79:25:f4:12"
            )
            for _ in range(10):
                noise_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            self.assertEqual(noise_service.top_unstable_clients(), [])
        finally:
            noise_service.repository.close()

    def test_ap_status_filters_noise_from_issue_sections(self) -> None:
        noise_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "ap-status-noise.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "ap-status-noise.db"),
        )
        noise_service.repository.initialize()
        try:
            line = (
                "<134>Cisco-00f8.2c26.6580: *apfMsConnTask_0: Apr 20 19:37:28.624: "
                "%APF-6-USE_DEFAULT_CIPHER_SUITE: apf_rsn_utils.c:3136 Using default settings "
                "for Group Management Cipher Suite for mobile 50:14:79:25:f4:12"
            )
            for _ in range(5):
                noise_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = noise_service.get_ap_status("00:f8:2c:26:65:80", 60)
            self.assertEqual(result["event_counts_by_type"], {})
            self.assertEqual(result["top_clients"], [])
            self.assertEqual(result["latest_events"], [])
        finally:
            noise_service.repository.close()

    def test_mobile_station_not_found_does_not_reduce_score_or_rankings(self) -> None:
        aux_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "mobile-station-not-found.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "mobile-station-not-found.db"),
        )
        aux_service.repository.initialize()
        try:
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<132>Cisco-00f8.2c26.6580: *spamApTask0: {timestamp}.358: "
                "%APF-4-MOBILESTATION_NOT_FOUND: apf_api.c:57734 Could not find the mobile "
                "50:14:79:c8:69:55 in internal database"
            )
            for _ in range(10):
                aux_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = aux_service.get_wifi_health(60)
            self.assertEqual(result["total_events"], 10)
            self.assertEqual(result["wifi_health_score"], 100)
            self.assertEqual(result["top_noisy_aps"], [])
            self.assertEqual(result["top_unstable_clients"], [])
            self.assertNotIn("unknown_wifi_event=", result["interpretation_hint"])
        finally:
            aux_service.repository.close()

    def test_ap_status_keeps_mobile_station_not_found_in_latest_events(self) -> None:
        aux_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "ap-status-aux.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "ap-status-aux.db"),
        )
        aux_service.repository.initialize()
        try:
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<132>Cisco-00f8.2c26.6580: *spamApTask0: {timestamp}.358: "
                "%APF-4-MOBILESTATION_NOT_FOUND: apf_api.c:57734 Could not find the mobile "
                "50:14:79:c8:69:55 in internal database"
            )
            for _ in range(5):
                aux_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = aux_service.get_ap_status("00:f8:2c:26:65:80", 60)
            self.assertEqual(result["event_counts_by_type"], {})
            self.assertEqual(result["top_clients"], [])
            self.assertEqual(len(result["latest_events"]), 5)
            self.assertTrue(
                all(event["reason_code"] == "mobile_station_not_found" for event in result["latest_events"])
            )
        finally:
            aux_service.repository.close()

    def test_safec_error_does_not_reduce_score_or_rankings(self) -> None:
        aux_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "safec-error.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "safec-error.db"),
        )
        aux_service.repository.initialize()
        try:
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<131>Cisco-00f8.2c26.6580: *apfMsConnTask_0: {timestamp}.103: "
                "%SAFEC-3-SAFEC_ERROR: safecWrapper.c:57 DATA INCONSISTENCY: (22) "
                "memcpy_s: n exceeds dmax"
            )
            for _ in range(8):
                aux_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = aux_service.get_wifi_health(60)
            self.assertEqual(result["total_events"], 8)
            self.assertEqual(result["wifi_health_score"], 100)
            self.assertEqual(result["top_noisy_aps"], [])
            self.assertEqual(result["top_unstable_clients"], [])
            self.assertNotIn("unknown_wifi_event=", result["interpretation_hint"])
        finally:
            aux_service.repository.close()

    def test_wme_and_incorrect_ap_signals_are_drilldown_only(self) -> None:
        db_path = Path(self.temp_dir.name) / "client-aux-signals.db"
        aux_service = WiFiDiagnosticsService(
            SQLiteRepository(db_path),
            AppConfig(db_path=db_path),
        )
        aux_service.repository.initialize()
        try:
            now = utc_now()
            reason_codes = (
                "wme:addts_request_parse_failed",
                "client_state:action_frame_incorrect_ap",
            )
            for index in range(6):
                reason_code = reason_codes[index % len(reason_codes)]
                aux_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=now - timedelta(seconds=index),
                        vendor="cisco",
                        device_id="Cisco-00f8.2c26.6580",
                        ap_name="AP-Aux",
                        ap_mac="00:f8:2c:26:65:80",
                        client_mac="22:ea:83:29:de:3f",
                        client_ip=None,
                        ssid=None,
                        band=None,
                        radio=None,
                        channel=None,
                        event_type="unknown_wifi_event",
                        severity="info",
                        reason_code=reason_code,
                        message=f"Auxiliary client signal {index}",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )

            health = aux_service.get_wifi_health(60)
            self.assertEqual(health["total_events"], 6)
            self.assertEqual(health["wifi_health_score"], 100)
            self.assertEqual(health["top_noisy_aps"], [])
            self.assertEqual(health["top_unstable_clients"], [])

            ap_status = aux_service.get_ap_status("AP-Aux", 60)
            self.assertEqual(ap_status["event_counts_by_type"], {})
            self.assertEqual(ap_status["top_clients"], [])
            self.assertEqual(len(ap_status["latest_events"]), 6)
        finally:
            aux_service.repository.close()

    def test_ap_status_keeps_safec_error_in_latest_events(self) -> None:
        aux_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "ap-status-safec.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "ap-status-safec.db"),
        )
        aux_service.repository.initialize()
        try:
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<131>Cisco-00f8.2c26.6580: *apfMsConnTask_0: {timestamp}.103: "
                "%SAFEC-3-SAFEC_ERROR: safecWrapper.c:57 DATA INCONSISTENCY: (22) "
                "memcpy_s: n exceeds dmax"
            )
            for _ in range(4):
                aux_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = aux_service.get_ap_status("00:f8:2c:26:65:80", 60)
            self.assertEqual(result["event_counts_by_type"], {})
            self.assertEqual(result["top_clients"], [])
            self.assertEqual(len(result["latest_events"]), 4)
            self.assertTrue(
                all(event["reason_code"] == "safec_error:memcpy_s_n_exceeds_dmax" for event in result["latest_events"])
            )
        finally:
            aux_service.repository.close()

    def test_ap_status_matches_aliases_by_name_or_mac(self) -> None:
        alias_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "ap-alias.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "ap-alias.db"),
        )
        alias_service.repository.initialize()
        try:
            alias_service.repository.upsert_ap_metadata(
                APMetadata(
                    ap_name="AP-Lobby",
                    vendor="cisco",
                    ap_mac="00:f8:2c:26:65:80",
                    mgmt_ip="198.51.100.200",
                )
            )
            now = utc_now()
            alias_service.repository.insert_normalized_event(
                NormalizedEvent(
                    ts=now,
                    vendor="cisco",
                    device_id="Cisco-00f8.2c26.6580",
                    ap_name="AP-Lobby",
                    ap_mac=None,
                    client_mac="aa:bb:cc:dd:ee:01",
                    client_ip=None,
                    ssid="CorpWiFi",
                    band=None,
                    radio=None,
                    channel=None,
                    event_type="auth_failure",
                    severity="warning",
                    reason_code="radius_timeout",
                    message="Auth failure on AP-Lobby",
                    raw_event_id=None,
                    parser_version="test",
                )
            )
            alias_service.repository.insert_normalized_event(
                NormalizedEvent(
                    ts=now,
                    vendor="cisco",
                    device_id="Cisco-00f8.2c26.6580",
                    ap_name=None,
                    ap_mac="00:f8:2c:26:65:80",
                    client_mac="aa:bb:cc:dd:ee:02",
                    client_ip=None,
                    ssid="CorpWiFi",
                    band=None,
                    radio=None,
                    channel=None,
                    event_type="client_disassociated",
                    severity="warning",
                    reason_code="client_left",
                    message="Disassoc on AP MAC identity",
                    raw_event_id=None,
                    parser_version="test",
                )
            )

            result = alias_service.get_ap_status("AP-Lobby", 60)
            self.assertEqual(result["ap_summary"]["ap_name"], "AP-Lobby")
            self.assertEqual(result["ap_summary"]["total_events"], 2)
            self.assertEqual({item["client_mac"] for item in result["top_clients"]}, {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"})
        finally:
            alias_service.repository.close()

    def test_ap_status_uses_mgmt_ip_when_only_mac_alias_exists(self) -> None:
        alias_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "ap-mgmt-ip.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "ap-mgmt-ip.db"),
        )
        alias_service.repository.initialize()
        try:
            alias_service.repository.upsert_ap_metadata(
                APMetadata(
                    ap_name="00:f8:2c:26:65:80",
                    vendor="cisco",
                    ap_mac="00:f8:2c:26:65:80",
                    mgmt_ip="198.51.100.200",
                )
            )
            timestamp = utc_now().strftime("%b %d %H:%M:%S")
            line = (
                f"<131>Cisco-00f8.2c26.6580: *Dot1x_NW_MsgTask_0: {timestamp}.903: "
                "%DOT1X-3-INVALID_REPLAY_CTR: 1x_eapkey.c:458 Invalid replay counter "
                "from client e2:c9:fa:b6:ff:47 - got 00 00 00 00 00 00 00 02, expected "
                "00 00 00 00 00 00 00 03"
            )
            alias_service.ingest_syslog(line, sender_ip="198.51.100.200", vendor_override="cisco")
            result = alias_service.get_ap_status("198.51.100.200", 60)
            self.assertEqual(result["ap_summary"]["ap_name"], "198.51.100.200")
            self.assertEqual(result["event_counts_by_type"]["auth_failure"], 1)
            self.assertEqual(result["latest_events"][0]["ap_name"], "198.51.100.200")
        finally:
            alias_service.repository.close()

    def test_client_instability_canonicalizes_top_ap_names(self) -> None:
        alias_service = WiFiDiagnosticsService(
            SQLiteRepository(Path(self.temp_dir.name) / "client-alias.db"),
            AppConfig(db_path=Path(self.temp_dir.name) / "client-alias.db"),
        )
        alias_service.repository.initialize()
        try:
            alias_service.repository.upsert_ap_metadata(
                APMetadata(
                    ap_name="AP-Lobby",
                    vendor="cisco",
                    ap_mac="00:f8:2c:26:65:80",
                    mgmt_ip="198.51.100.200",
                )
            )
            now = utc_now()
            for ap_name, ap_mac in (("AP-Lobby", None), (None, "00:f8:2c:26:65:80")):
                alias_service.repository.insert_normalized_event(
                    NormalizedEvent(
                        ts=now,
                        vendor="cisco",
                        device_id="Cisco-00f8.2c26.6580",
                        ap_name=ap_name,
                        ap_mac=ap_mac,
                        client_mac="aa:bb:cc:dd:ee:01",
                        client_ip=None,
                        ssid="CorpWiFi",
                        band=None,
                        radio=None,
                        channel=None,
                        event_type="auth_failure",
                        severity="warning",
                        reason_code="radius_timeout",
                        message="Client instability event",
                        raw_event_id=None,
                        parser_version="test",
                    )
                )

            result = alias_service.get_client_instability("aa:bb:cc:dd:ee:01", 60)
            self.assertEqual(result["top_aps"], [{"ap_name": "AP-Lobby", "count": 2}])
        finally:
            alias_service.repository.close()


if __name__ == "__main__":
    unittest.main()
