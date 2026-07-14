import unittest

from app.scope import ScopeRule, is_target_in_scope, validate_targets_in_scope


class ScopeValidationTests(unittest.TestCase):
    def test_domain_scope_allows_domain_and_subdomain(self) -> None:
        rules = [ScopeRule(kind="domain", value="example-owned.com")]

        self.assertTrue(is_target_in_scope("example-owned.com", rules))
        self.assertTrue(is_target_in_scope("app.example-owned.com", rules))

    def test_domain_scope_rejects_lookalike_domain(self) -> None:
        rules = [ScopeRule(kind="domain", value="example-owned.com")]

        self.assertFalse(is_target_in_scope("badexample-owned.com", rules))
        self.assertFalse(is_target_in_scope("example-owned.com.attacker.test", rules))

    def test_cidr_scope_allows_ip_inside_network(self) -> None:
        rules = [ScopeRule(kind="cidr", value="203.0.113.0/28")]

        self.assertTrue(is_target_in_scope("203.0.113.5", rules))
        self.assertFalse(is_target_in_scope("203.0.114.5", rules))

    def test_validate_targets_returns_only_out_of_scope_targets(self) -> None:
        rules = [
            ScopeRule(kind="domain", value="example-owned.com"),
            ScopeRule(kind="cidr", value="203.0.113.0/28"),
        ]

        out_of_scope = validate_targets_in_scope(
            ["app.example-owned.com", "203.0.113.10", "other.test"],
            rules,
        )

        self.assertEqual(out_of_scope, ["other.test"])


if __name__ == "__main__":
    unittest.main()

