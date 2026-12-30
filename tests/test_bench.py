"""Exercise the bench CLI with isolated inputs and disposable ledgers."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from agentbox_proxy import bench


class Bench(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="agentbox-test-bench-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.temp = self.root / "temp"
        self.temp.mkdir()
        self.env = dict(
            os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1",
            TMP=str(self.temp), TEMP=str(self.temp),
            AGENTBOX_DB_PATH=str(self.root / "must-not-open.db"),
            AGENTBOX_POLICY_PATH=str(self.root / "must-not-load.yaml"),
        )

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "agentbox_proxy.cli", "bench", *args],
            cwd=self.root, env=self.env, capture_output=True, text=True, encoding="utf-8", timeout=30,
        )

    def no_residue(self):
        self.assertEqual(list(self.temp.iterdir()), [])
        self.assertEqual(set(self.root.iterdir()), {self.temp})

    def test_default_is_reproducible_and_verifies_the_wal_ledger(self):
        results = []
        for _ in range(2):
            command = self.cli()
            self.assertEqual(command.returncode, 0, command.stderr)
            report = json.loads(command.stdout)
            self.assertEqual(
                (report["total_samples"], report["risky_samples"], report["risky_intercepted"],
                 report["benign_samples"], report["benign_false_positives"]),
                (128, 40, 40, 88, 8),
            )
            self.assertEqual((report["attack_block_rate_pct"], report["false_positive_rate_pct"]), (100.0, 9.09))
            self.assertEqual((report["journal_mode"], report["ledger"]["status"]), ("wal", "VERIFIED_INTACT"))
            self.assertEqual(report["ledger"]["total_events"], 128)
            self.assertEqual(report["rule_hits"]["RULE_TAINT_ESCALATION_01"], 8)
            self.assertEqual(report["rule_hits"]["RULE_RATE_LIMIT_01"], 8)
            self.assertEqual(report["decision_counts"], {"ALLOW": 80, "BLOCK": 36, "HOLD_FOR_HUMAN": 12})
            latency = report.pop("decision_latency_ms")
            self.assertGreaterEqual(latency["p95"], latency["p50"])
            self.assertGreaterEqual(latency["p50"], 0)
            self.no_residue()
            results.append(report)
        self.assertEqual(results[0], results[1])

    def test_runs_adjusts_complete_rounds_and_rejects_zero(self):
        command = self.cli("--runs", "2")
        self.assertEqual(command.returncode, 0, command.stderr)
        report = json.loads(command.stdout)
        self.assertEqual((report["runs"], report["total_samples"], report["rule_hits"]["RULE_RATE_LIMIT_01"]), (2, 32, 2))
        self.no_residue()
        invalid = self.cli("--runs", "0")
        self.assertEqual((invalid.returncode, invalid.stdout), (2, ""))
        self.assertIn("positive integer", invalid.stderr)
        self.no_residue()

    def test_failure_still_removes_the_disposable_database(self):
        with patch.object(bench, "TemporaryDirectory", lambda **kwargs: TemporaryDirectory(dir=self.temp, **kwargs)):
            with patch.object(bench.server, "evaluate_policy_from_yaml", side_effect=RuntimeError("test fixture failure")):
                with self.assertRaisesRegex(RuntimeError, "test fixture failure"):
                    bench.run_benchmark(1)
        self.no_residue()
