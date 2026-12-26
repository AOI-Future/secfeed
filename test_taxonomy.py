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


if __name__ == "__main__":
    unittest.main()
