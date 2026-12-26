import unittest

from taxonomy import classify_th


class RceWordBoundaryTests(unittest.TestCase):
    def test_words_ending_in_rce_are_not_tagged_th02(self):
        for text in (
            "Open-Source Maintainers Patch Flaws Found by an AI agent",
            "LLM-Assisted Resource-Aware Online AutoML",
            "Brute force protection for AI agent dashboards",
        ):
            with self.subTest(text=text):
                self.assertNotIn("TH-02", classify_th(text))

    def test_standalone_rce_is_still_tagged_th02(self):
        for text in ("RCE in an AI agent framework", "LLM gateway bug (rce)"):
            with self.subTest(text=text):
                self.assertIn("TH-02", classify_th(text))


class PullRequestSupplyChainTests(unittest.TestCase):
    def test_attacks_on_builds_through_pull_requests_are_th07(self):
        for text in (
            "Attackers Run Malicious Code in Gemini CLI and Other Builds via Unmerged Pull Requests",
            "Pwn Request flaw in an AI agent repository leaks CI secrets",
            "Pull requests ran attacker-controlled code in the Claude build pipeline",
        ):
            with self.subTest(text=text):
                self.assertIn("TH-07", classify_th(text))

    def test_ordinary_pull_request_text_is_not_th07(self):
        for text in (
            "Copilot now reviews pull requests automatically",
            "An LLM agent that opens pull requests to fix vulnerable code",
            "Copilot leaves thousands of unmerged pull requests behind",
            "Unmerged pull requests ran attacker code in a parser build",
        ):
            with self.subTest(text=text):
                self.assertNotIn("TH-07", classify_th(text))


if __name__ == "__main__":
    unittest.main()
