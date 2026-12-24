"""Runs the public benchmark dataset in benchmark_cases.json."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from checker import check_link_or_message, check_package  # noqa: E402

DATA = json.loads(
    (Path(__file__).resolve().parent / "benchmark_cases.json").read_text())


class BenchmarkTests(unittest.TestCase):
    def test_link_cases(self):
        for case in DATA["link_cases"]:
            with self.subTest(case=case["id"]):
                result = check_link_or_message(case["input"])
                if "expect_verdict" in case:
                    self.assertEqual(result["verdict"],
                                     case["expect_verdict"])
                if "expect_not_verdict" in case:
                    self.assertNotEqual(result["verdict"],
                                        case["expect_not_verdict"])
                if case.get("expect_seed_warning"):
                    self.assertTrue(result["seed_warning"])

    def test_package_cases(self):
        for case in DATA["package_cases"]:
            with self.subTest(case=case["id"]):
                result = check_package(case["input"])
                if "expect_score" in case:
                    self.assertEqual(result["score"], case["expect_score"])
                if "expect_min_score" in case:
                    self.assertGreaterEqual(result["score"],
                                            case["expect_min_score"])
                if case.get("expect_seed_warning"):
                    self.assertTrue(result["seed_warning"])


if __name__ == "__main__":
    unittest.main()
