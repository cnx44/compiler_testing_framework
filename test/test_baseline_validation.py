import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from src.campaign_runner import CampaignRun
from src.config_parser import (
    Campaign,
    ControlFlowMode,
    DataProtectionMode,
    RunnerTest,
    TargetFunction,
)
from src.env import Environment


class BaselineValidationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        source = self.root / "sample.c"
        source.touch()
        self.test = RunnerTest(
            name="baseline",
            programs=[str(source)],
            data_protection=DataProtectionMode.NONE,
            control_flow_protection=ControlFlowMode.NONE,
            functions=[TargetFunction("main")],
            measurement_repetitions=3,
        )
        self.output = {"returncode": 0, "stdout": "ok\n", "stderr": ""}

    def run_campaign(self, tests, outputs):
        def fake_process(command, **kwargs):
            output = next(outputs)
            return subprocess.CompletedProcess(command, **output)

        def fake_compile(runner, *_args):
            Path(runner.exe).touch()

        campaign = CampaignRun(
            Campaign(tests), Environment(), self.root / "campaign.log"
        )
        with (
            patch("src.campaign_runner.OracleRunner._compile", fake_compile),
            patch("src.campaign_runner.AspisRunner._compile", fake_compile),
            patch(
                "src.campaign_runner.ProgramRunner._debug_snapshot",
                return_value={"variables": {}, "registers": {}},
            ),
            patch("src.campaign_runner.subprocess.run", side_effect=fake_process) as process,
            patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[]) as inject,
        ):
            campaign.run_campaign([])
        return campaign, inject, process

    def test_checks_every_native_repetition_in_each_variant(self):
        changes = {"stdout": "changed", "stderr": "warning", "returncode": 1}
        for variant, first in (("Oracle", 0), ("ASPIS", 3)):
            for field, value in changes.items():
                with self.subTest(variant=variant, field=field):
                    samples = [self.output] * 6
                    samples[first + 1] = dict(self.output, **{field: value})
                    campaign, inject, process = self.run_campaign([self.test], iter(samples))

                    inject.assert_not_called()
                    self.assertEqual(process.call_count, 6)
                    self.assertEqual(campaign.results, [])
                    self.assertFalse(campaign.summary_path.exists())
                    self.assertIn(
                        f"  {variant} {field} differs between native repetitions 1 and 2: "
                        f"{self.output[field]!r} != {value!r}",
                        campaign.log,
                    )

    def test_skips_mismatched_baseline_and_continues_campaign(self):
        test = replace(self.test, measure_overhead=False)
        subsequent = replace(test, name="valid", compiler_flags=["-O2"])
        different = {"returncode": 1, "stdout": "ok", "stderr": "warning"}
        samples = iter([self.output, different, self.output, self.output])

        campaign, inject, process = self.run_campaign([test, subsequent], samples)

        inject.assert_called_once()
        self.assertEqual(process.call_count, 4)
        self.assertIn(
            "ERROR: Native baseline mismatch [baseline]: fault injection skipped.",
            campaign.log,
        )
        for field in different:
            self.assertIn(f"{field}: DIFF", campaign.log)
        self.assertEqual([result["name"] for result in campaign.results], ["valid"])
        self.assertEqual(json.loads(campaign.summary_path.read_text()), campaign.results)

    def test_overhead_comparison_keeps_results_for_divergent_native_runs(self):
        test = replace(self.test, functions=[])
        different = dict(self.output, stdout="different")
        samples = iter([self.output, different, self.output, different, self.output, different])

        campaign, inject, _ = self.run_campaign([test], samples)

        inject.assert_not_called()
        self.assertIn("stdout: DIFF", campaign.log)
        self.assertEqual(len(campaign.results), 1)
        result = campaign.results[0]
        self.assertEqual(result["injections"]["total"], 0)
        self.assertIn("execution_time_seconds", result["difference"])
