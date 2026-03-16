import unittest

from src.ai.engines.dual_engine import AIService
from src.config.app_settings import AIEngineSettings


class AIServiceTests(unittest.TestCase):
    def test_generate_mutated_pocs_extracts_markdown_wrapped_json_array(self):
        service = AIService(
            settings=AIEngineSettings(
                base_url="https://example.test/v1",
                api_key="test-key",
                model="gpt-4o",
            )
        )
        service._build_client = lambda: object()
        service._complete_chat_text = lambda client, system_prompt, user_prompt: (
            "```json\n"
            '["<svg/onload=1>", "&lt;img src=x onerror=1&gt;", "a", "b", "c"]\n'
            "```"
        )

        payloads = service.generate_mutated_pocs({"param": "q"})

        self.assertEqual(
            payloads,
            ["<svg/onload=1>", "&lt;img src=x onerror=1&gt;", "a", "b", "c"],
        )

    def test_generate_mutated_pocs_limits_to_five_unique_strings(self):
        service = AIService(
            settings=AIEngineSettings(
                base_url="https://example.test/v1",
                api_key="test-key",
                model="gpt-4o",
            )
        )
        service._build_client = lambda: object()
        service._complete_chat_text = lambda client, system_prompt, user_prompt: (
            '["one", "two", "two", "three", "four", "five", "six"]'
        )

        payloads = service.generate_mutated_pocs({"param": "q"})

        self.assertEqual(payloads, ["one", "two", "three", "four", "five"])


if __name__ == "__main__":
    unittest.main()
