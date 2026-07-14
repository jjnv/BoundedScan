import unittest

from app.scanner import selected_ports, run_scan
from app.schemas import ScanJob, ScanProfile


class ScannerTests(unittest.TestCase):
    def test_selected_ports_uses_profile_defaults(self) -> None:
        job = ScanJob(
            scope_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["example-owned.com"],
            scan_profile=ScanProfile.fingerprint_only,
            approval_ref="GRC-1",
        )

        self.assertEqual(selected_ports(job), [80, 443, 8080, 8443])

    def test_selected_ports_sorts_deduplicates_and_filters_invalid_values(self) -> None:
        job = ScanJob(
            scope_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["example-owned.com"],
            scan_profile=ScanProfile.low_impact_external_baseline,
            approval_ref="GRC-1",
            ports=[443, 80, 80, 0, 70000],
        )

        self.assertEqual(selected_ports(job), [80, 443])

    def test_passive_scan_does_not_probe_ports(self) -> None:
        job = ScanJob(
            scope_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["127.0.0.1"],
            scan_profile=ScanProfile.passive_discovery,
            approval_ref="GRC-1",
        )

        result = run_scan(job)

        self.assertEqual(result.targets_scanned, 1)
        self.assertEqual(result.open_ports, 0)
        self.assertEqual(result.results[0].resolved_ips, ["127.0.0.1"])
        self.assertEqual(result.results[0].ports, [])


if __name__ == "__main__":
    unittest.main()
