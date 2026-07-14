import unittest

from app.ai import build_vulnerability_prompt, fallback_explanation, strip_thinking
from app.schemas import VulnerabilityExplanationRequest


class AIPromptTests(unittest.TestCase):
    def test_prompt_keeps_defensive_boundaries(self) -> None:
        prompt = build_vulnerability_prompt(
            VulnerabilityExplanationRequest(
                title="TLS configuration below internal baseline",
                asset="app.example-owned.com",
                observed_evidence=["TLS validator reported policy mismatch"],
                cve=None,
                audience="technical",
            )
        )

        self.assertIn("No incluyas payloads", prompt)
        self.assertIn("Evidencia observada", prompt)
        self.assertIn("app.example-owned.com", prompt)

    def test_strip_thinking_removes_model_reasoning_block(self) -> None:
        text = "<think>internal reasoning</think>\nRespuesta final"

        self.assertEqual(strip_thinking(text), "Respuesta final")

    def test_fallback_is_marked_as_not_llm(self) -> None:
        response = fallback_explanation(
            VulnerabilityExplanationRequest(
                title="TLS configuration below internal baseline",
                asset="app.example-owned.com",
                observed_evidence=["TLS validator reported policy mismatch"],
            ),
            "timeout",
        )

        self.assertIn("fallback-no-llm", response.model)
        self.assertIn("reescaneo autorizado", response.explanation)


if __name__ == "__main__":
    unittest.main()
