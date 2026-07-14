import unittest
from unittest.mock import patch

from app.offensive_validation import (
    AGGRESSIVE_TECHNIQUES,
    build_offensive_validation_plan,
    run_offensive_validation,
    validate_job_profile,
    validate_rules_of_engagement,
)
from app.schemas import OffensiveValidationJob, OffensiveValidationProfile, RulesOfEngagement


class OffensiveValidationTests(unittest.TestCase):
    def test_rules_block_kill_switch(self) -> None:
        rules = RulesOfEngagement(emergency_contact="soc@example.com", kill_switch=True)

        self.assertIn("kill switch is active", validate_rules_of_engagement(rules))

    def test_rules_block_prohibited_allowed_technique(self) -> None:
        rules = RulesOfEngagement(
            emergency_contact="soc@example.com",
            allowed_techniques=["safe_validation", "persistence"],
        )

        self.assertTrue(any("prohibited techniques" in error for error in validate_rules_of_engagement(rules)))

    def test_dry_run_does_not_touch_network(self) -> None:
        job = OffensiveValidationJob(
            engagement_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["127.0.0.1"],
            ports=[80],
            dry_run=True,
            justification="authorized validation test",
        )
        result = run_offensive_validation(job, RulesOfEngagement(emergency_contact="soc@example.com"))

        self.assertEqual(result.validated_count, 0)
        self.assertEqual(result.observations[0].status, "skipped")
        self.assertIn("Dry run", result.observations[0].evidence)

    def test_aggressive_profile_is_blocked_in_production(self) -> None:
        job = OffensiveValidationJob(
            engagement_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["127.0.0.1"],
            ports=[80],
            profile=OffensiveValidationProfile.pentest_lab_aggressive,
            justification="authorized validation test",
        )
        rules = RulesOfEngagement(
            emergency_contact="soc@example.com",
            environment="production",
            allowed_techniques=["safe_validation", *sorted(AGGRESSIVE_TECHNIQUES)],
        )

        errors = validate_job_profile(job, rules)

        self.assertTrue(any("blocked in production" in error for error in errors))

    def test_aggressive_plan_respects_request_budget(self) -> None:
        job = OffensiveValidationJob(
            engagement_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["127.0.0.1"],
            ports=[80],
            profile=OffensiveValidationProfile.pentest_lab_aggressive,
            justification="authorized validation test",
        )
        rules = RulesOfEngagement(
            emergency_contact="soc@example.com",
            environment="staging",
            max_impact_level="low",
            max_requests=10,
            allowed_techniques=["safe_validation", *sorted(AGGRESSIVE_TECHNIQUES)],
        )

        plan = build_offensive_validation_plan(job, rules)

        self.assertTrue(plan.executable)
        self.assertEqual(plan.estimated_requests, 10)
        self.assertTrue(any(step.technique == "bounded_fuzzing" for step in plan.steps))
        self.assertTrue(any("exceeds the budget" in warning for warning in plan.warnings))

    @patch("app.offensive_validation.socket.create_connection")
    @patch("app.offensive_validation.http.client.HTTPConnection")
    def test_aggressive_dry_run_never_opens_connections(self, http_connection, tcp_connection) -> None:
        job = OffensiveValidationJob(
            engagement_id="00000000-0000-0000-0000-000000000001",
            requested_by="security@example.com",
            targets=["127.0.0.1"],
            ports=[80],
            profile=OffensiveValidationProfile.pentest_lab_aggressive,
            dry_run=True,
            justification="authorized validation test",
        )
        rules = RulesOfEngagement(
            emergency_contact="soc@example.com",
            environment="lab",
            max_impact_level="low",
            allowed_techniques=["safe_validation", *sorted(AGGRESSIVE_TECHNIQUES)],
        )

        result = run_offensive_validation(job, rules)

        self.assertEqual(result.total_requests, 0)
        self.assertTrue(result.observations)
        tcp_connection.assert_not_called()
        http_connection.assert_not_called()


if __name__ == "__main__":
    unittest.main()
