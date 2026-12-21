import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from src.campaign_runner import CampaignRun
from src.config_parser import Campaign, RunnerTest, DataProtectionMode, ControlFlowMode, TargetFunction, TargetVariable
from src.models import ExecutionResult, ExecutionState, TerminationEvent
from src.env import Environment


class CampaignRegressionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "main.c"
        self.source.touch()
        self.case = RunnerTest("test", [str(self.source)], DataProtectionMode.NONE,
                              ControlFlowMode.NONE, functions=[TargetFunction("main")])
        self.results = {"returncode": 0, "stdout": "", "stderr": "", "variables": {},
                        "execution_time_seconds": 1.0, "binary_size_bytes": 100}

    def runner(self, runs):
        return CampaignRun(Campaign(runs), Environment(), self.root / "campaign.log")

    def mock_runner(self):
        runner = Mock()
        runner.execute.return_value = self.results
        runner.results = self.results
        return runner

    def test_cache_respects_effective_measurements_and_timeout(self):
        runs = [self.case, replace(self.case, name="reps", execution_repetitions=2),
                replace(self.case, name="timeout", timeout_ms=100),
                replace(self.case, name="reuse")]
        with (patch("src.campaign_runner.OracleRunner", side_effect=lambda *a, **k: self.mock_runner()) as oracle,
              patch("src.campaign_runner.AspisRunner", side_effect=lambda *a, **k: self.mock_runner()) as aspis,
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[])):
            runner = self.runner(runs)
            runner.run_campaign()
        self.assertEqual(len(runner.results), 4)
        self.assertEqual(oracle.call_count, 3)
        self.assertEqual(aspis.call_count, 3)

    def test_explicit_measurements_do_not_depend_on_injection_repetitions(self):
        run = replace(self.case, execution_repetitions=2, measurement_repetitions=7)
        oracle_runner, aspis_runner = self.mock_runner(), self.mock_runner()
        with (patch("src.campaign_runner.OracleRunner", return_value=oracle_runner) as oracle,
              patch("src.campaign_runner.AspisRunner", return_value=aspis_runner),
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[])):
            runner = self.runner([run, replace(run, name="second", execution_repetitions=3)])
            runner.run_campaign()
        oracle.assert_called_once()
        oracle_runner.execute.assert_called_once_with([], [], 7, ["main"], measure_overhead=True)
        self.assertEqual(len(runner.results), 2)

    def test_cache_keeps_snapshots_for_different_array_lengths_separate(self):
        runs = []
        for length in (2, 4):
            functions = [TargetFunction("main", [TargetVariable("buffer", length)])]
            runs.append(replace(self.case, name=f"length-{length}", functions=functions))

        def runner_with_array(*args, **kwargs):
            runner = self.mock_runner()

            def execute(*args, var_lengths, **kwargs):
                length = int(var_lengths["buffer"])
                value = "{" + ", ".join(["1", "2", "3", "4"][:length]) + "}"
                runner.results = dict(self.results, variables={"buffer": value})
                return runner.results

            runner.execute.side_effect = execute
            return runner

        with (patch("src.campaign_runner.OracleRunner", side_effect=runner_with_array),
              patch("src.campaign_runner.AspisRunner", side_effect=runner_with_array),
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[])):
            campaign = self.runner(runs)
            campaign.run_campaign()

        for variant in ("oracle", "aspis"):
            values = [result[variant]["variables"]["buffer"] for result in campaign.results]
            self.assertEqual(values, ["{1, 2}", "{1, 2, 3, 4}"])

    def test_multiple_functions_use_their_own_variables_lengths_and_log_values(self):
        def functions(length):
            return [
                TargetFunction("f", [TargetVariable("buf", length), TargetVariable("left")]),
                TargetFunction("g", [TargetVariable("buf", 8)]),
                TargetFunction("h", [TargetVariable("buf")]),
            ]

        run = replace(self.case, functions=functions(4))
        changed = replace(run, name="changed", functions=functions(6))
        campaign = self.runner([run, changed, replace(run, name="cached")])
        snapshot_requests = {"oracle": [], "aspis": []}

        def fake_process(command, **kwargs):
            env = kwargs.get("env")
            if env is None:
                return subprocess.CompletedProcess(command, 0, "", "")

            function = env["TARGET_FUNC"]
            names = env["VARS_TO_CHECK"]
            lengths = env["VAR_LENGTHS"]
            variant = Path(command[command.index("--args") + 1]).read_text()
            snapshot_requests[variant].append((function, names, lengths))

            data = [1] * int(lengths.split(":")[1]) if lengths else []
            if variant == "aspis" and function == "f":
                data[0] = 9
            array = "@@LOCALS@@\nbuf = {" + ", ".join(map(str, data)) + "}\n" if data else ""
            left = "left = 7\n" if "left" in names.split(",") else ""
            stdout = f"@@ARGS@@\n@@LOCALS@@\n@@GLOBALS@@\nbuf = 0x1234\n{left}{array}@@REGISTERS@@\npc = 0x1\n"
            return subprocess.CompletedProcess(command, 0, stdout, "")

        def compile_oracle(runner, *_args):
            Path(runner.exe).write_text("oracle")

        def compile_aspis(runner, *_args):
            Path(runner.exe).write_text("aspis")

        with (patch("src.campaign_runner.OracleRunner._compile", compile_oracle),
              patch("src.campaign_runner.AspisRunner._compile", compile_aspis),
              patch("src.campaign_runner.ProgramRunner._debuggers", return_value=["gdb"]),
              patch("src.campaign_runner.subprocess.run", side_effect=fake_process),
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[])):
            campaign.run_campaign()

        for variant in ("oracle", "aspis"):
            self.assertEqual(snapshot_requests[variant], [
                ("f", "buf,left", "buf:4"), ("g", "buf", "buf:8"), ("h", "buf", ""),
                ("f", "buf,left", "buf:6"), ("g", "buf", "buf:8"), ("h", "buf", ""),
            ])
            snapshots = [result[variant]["snapshots"] for result in campaign.results]
            first = "1" if variant == "oracle" else "9"
            self.assertEqual([snapshot["f"]["variables"]["buf"] for snapshot in snapshots], [
                f"{{{first}, 1, 1, 1}}", f"{{{first}, 1, 1, 1, 1, 1}}", f"{{{first}, 1, 1, 1}}",
            ])
            self.assertEqual(snapshots[0]["g"]["variables"], {"buf": "{1, 1, 1, 1, 1, 1, 1, 1}"})
        self.assertIn("  DIFF f.buf: oracle={1, 1, 1, 1} aspis={9, 1, 1, 1}", campaign.log)
        self.assertIn("  OK g.buf: oracle={1, 1, 1, 1, 1, 1, 1, 1} aspis={1, 1, 1, 1, 1, 1, 1, 1}", campaign.log)
        self.assertIn("  OK h.buf: oracle=0x1234 aspis=0x1234", campaign.log)

    def test_legacy_comparison_uses_aggregate_variables(self):
        result = dict(self.results, variables={"x": "1"}, snapshots={"main": {"variables": {"x": "2"}}})
        campaign = self.runner([self.case])
        for variables in (["x"], {}):
            self.assertIn("  OK x: oracle=1 aspis=1", campaign._comparison_lines(result, result, variables))

    def test_failed_snapshot_releases_runner_and_does_not_poison_cache(self):
        failed = self.mock_runner()
        failed.execute.side_effect = RuntimeError("snapshot failure")
        success = self.mock_runner()
        with (patch("src.campaign_runner.OracleRunner", side_effect=[failed, success]),
              patch("src.campaign_runner.AspisRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[])):
            runner = self.runner([self.case, replace(self.case, name="retry")])
            runner.run_campaign()
        failed.cleanup.assert_called_once()
        success.cleanup.assert_called_once()
        self.assertEqual(len(runner.results), 1)
        self.assertEqual(runner.results[0]["name"], "retry")

    def test_bad_arguments_file_does_not_abort_other_tests(self):
        other = self.root / "other.c"
        other.touch()
        self.source.with_suffix(".values").write_bytes(b"\xff")
        with (patch("src.campaign_runner.OracleRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.AspisRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[])):
            runner = self.runner([self.case, replace(self.case, name="second", programs=[str(other)])])
            runner.run_campaign()
        self.assertEqual([result["name"] for result in runner.results], ["second"])
        self.assertIn("Unable to read arguments", runner.log_path.read_text())

    def test_classification_uses_injected_functions_own_snapshot(self):
        functions = [TargetFunction(name, [TargetVariable("x")]) for name in ("first", "second")]
        self.results.update(variables={"x": "2"}, snapshots={
            "first": {"variables": {"x": "1"}}, "second": {"variables": {"x": "2"}}})
        injectors = []
        for value in ("1", "2"):
            injector = Mock()
            injector.run.return_value = ExecutionResult(TerminationEvent.RETURNED, ExecutionState(variables={"x": value}))
            injectors.append([injector])
        with (patch("src.campaign_runner.OracleRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.AspisRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.BaseInjector.create_for_target", side_effect=injectors)):
            runner = self.runner([replace(self.case, functions=functions)])
            runner.run_campaign()
        self.assertEqual(runner.results[0]["injections"]["masked"], 2)
        self.assertEqual(runner.results[0]["injections"]["latent"], 0)

    def test_debugger_failures_are_retried_not_counted_as_target_crashes(self):
        injector = Mock()
        injector.run.return_value = ExecutionResult(TerminationEvent.INTERNAL_ERROR, ExecutionState(error="startup failed"))
        with (patch("src.campaign_runner.OracleRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.AspisRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.BaseInjector.create_for_target", return_value=[injector])):
            runner = self.runner([self.case])
            runner.run_campaign()
        self.assertEqual(injector.run.call_count, 2)
        summary = json.loads(runner.summary_path.read_text())[0]["injections"]
        self.assertEqual(summary["requested"], 1)
        self.assertEqual(summary["failed_attempts"], 2)
        self.assertEqual(summary["total"], 0)
        self.assertEqual(summary["crash"], 0)
        self.assertTrue(any("Injection campaign incomplete" in line for line in runner.log))

    def test_recovered_attempts_and_missing_coverage_are_not_extra_outcomes(self):
        broken = ExecutionResult(TerminationEvent.INTERNAL_ERROR, ExecutionState(error="no frame"))
        returned = ExecutionResult(TerminationEvent.RETURNED, ExecutionState())
        first, second = Mock(), Mock()
        first.run.side_effect = [broken, returned]
        second.run.return_value = returned
        functions = [TargetFunction("main"), TargetFunction("work", [TargetVariable("x")])]
        with (patch("src.campaign_runner.OracleRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.AspisRunner", return_value=self.mock_runner()),
              patch("src.campaign_runner.BaseInjector.create_for_target", side_effect=[[first], [second]])):
            runner = self.runner([replace(self.case, functions=functions)])
            runner.run_campaign()
        summary = json.loads(runner.summary_path.read_text())[0]["injections"]
        self.assertEqual(summary["requested"], 2)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["failed_attempts"], 1)
        self.assertEqual(summary["without_variables"], 1)
        self.assertEqual(summary["masked"], 1)
        self.assertEqual(summary["unobservable"], 1)

    def test_unobservable_values_do_not_create_false_masked_or_latent_results(self):
        runner = self.runner([])
        function = TargetFunction("main", [TargetVariable("x"), TargetVariable("y")])
        for invalid in (None, "", "<error: No symbol>", "<optimized out>", "<unavailable>"):
            for position in range(3):
                with self.subTest(value=invalid, position=position):
                    values = [{"x": "1", "y": "2"} for _ in range(3)]
                    if invalid is None:
                        del values[position]["y"]
                    else:
                        values[position]["y"] = invalid
                    values[2]["x"] = "3"
                    result = ExecutionResult(TerminationEvent.RETURNED, ExecutionState(variables=values[2]))
                    summary = runner._classify_injections(
                        [(result, function)], {"variables": values[0]}, {"variables": values[1]})
                    self.assertEqual(summary["unobservable"], 1)
                    source = ("oracle", "aspis", "injected")[position]
                    self.assertEqual(summary["unobservable_states"][0]["reasons"], {"y": f"unreadable: {source}"})
                    self.assertEqual(summary["masked"] + summary["latent"], 0)

    def test_classification_requires_comparable_baselines_and_preserves_output_priority(self):
        runner = self.runner([])
        function = TargetFunction("main", [TargetVariable("x")])
        for expected, original, injected, output, outcome in (
            ("1", "2", "2", "", "unobservable"),
            ("1", "1", "2", "", "latent"),
            ("1", "1", "1", "", "masked"),
            ("<error: missing>", "<error: missing>", "<error: missing>", "", "unobservable"),
            ("1", "1", "<optimized out>", "changed", "sdc"),
        ):
            with self.subTest(outcome=outcome):
                result = ExecutionResult(TerminationEvent.RETURNED,
                                         ExecutionState(stdout=output, variables={"x": injected}))
                summary = runner._classify_injections(
                    [(result, function)], {"variables": {"x": expected}}, {"variables": {"x": original}})
                self.assertEqual(summary[outcome], 1)
                self.assertEqual(sum(summary[k] for k in ("unobservable", "masked", "sdc", "latent")), 1)
