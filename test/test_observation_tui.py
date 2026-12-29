import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.env import Environment
from src.front_end import AspisTui, _validate_results


class ObservationTuiTest(unittest.TestCase):
    def summary(self, injections):
        tui = AspisTui(Environment())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            path.write_text(
                json.dumps([{"name": "example", "injections": injections}]),
                encoding="utf-8",
            )
            with (
                patch.object(tui, "_file_picker", return_value=path),
                patch.object(tui, "_frame"),
                patch.object(tui, "_write") as write,
                patch.object(tui, "_width", return_value=100),
                patch.object(tui, "_height", return_value=40),
                patch.object(tui, "_message") as message,
                patch.object(tui, "_key", return_value=27),
            ):
                tui._view_campaign_results()
            message.assert_not_called()
        return " ".join(
            " ".join(call.args[2].split()) for call in write.call_args_list
        )

    def test_partial_coverage_and_distinct_outcomes(self):
        summary = self.summary({
            "total": 4,
            "requested": 5,
            "failed_attempts": 6,
            "without_variables": 1,
            "unobservable": 1,
            "masked": 1,
            "latent": 1,
            "crash": 1,
        })
        self.assertIn("Requested injections : 5 (INCOMPLETE)", summary)
        self.assertIn("Failed attempts : 6", summary)
        self.assertIn("Without variables : 1", summary)
        self.assertIn("State coverage : partial", summary)
        for label in ("Masked", "Latent (State mismatch)", "Unobservable"):
            self.assertIn(f"{label} : 1 (25.0%)", summary)

    def test_summary_columns_are_aligned(self):
        tui = AspisTui(Environment())
        results = [{"name": "example", "timeout_ms": 8000, "injections": {
            "total": 100, "requested": 120, "failed_attempts": 6,
            "without_variables": 1, "unobservable": 1, "masked": 90, "sdc": 9,
        }}]
        with (
            patch.object(tui, "_frame"),
            patch.object(tui, "_write") as write,
            patch.object(tui, "_width", return_value=100),
            patch.object(tui, "_height", return_value=40),
            patch.object(tui, "_key", return_value=27),
        ):
            tui._campaign_summary("results.json", results)
        rows = [call.args[2] for call in write.call_args_list
                if call.args[2].startswith("  ")]
        self.assertEqual({row.index(":") for row in rows}, {28})
        self.assertEqual(len({len(row) for row in rows if row.endswith("%)")}), 1)

    def test_latent_unavailable_when_all_injections_lack_variables(self):
        summary = self.summary({
            "total": 2, "without_variables": 2, "masked": 1, "crash": 1,
        })
        self.assertIn("State coverage : absent", summary)
        self.assertIn("Latent (State mismatch) : N/A", summary)
        self.assertIn("Crashes (HW, Segfault) : 1 (50.0%)", summary)

    def test_all_unreadable_states_mean_absent_coverage(self):
        summary = self.summary({"total": 2, "unobservable": 2})
        self.assertIn("State coverage : absent", summary)
        self.assertIn("Unobservable : 2 (100.0%)", summary)

    def test_missing_and_unreadable_states_together_mean_absent_coverage(self):
        summary = self.summary({
            "total": 2, "without_variables": 1, "unobservable": 1, "masked": 1,
        })
        self.assertIn("State coverage : absent", summary)

    def test_incomplete_empty_sample_has_no_percentages(self):
        summary = self.summary({
            "total": 0, "requested": 2, "failed_attempts": 3,
            "without_variables": 0, "unobservable": 0,
        })
        self.assertIn("Requested injections : 2 (INCOMPLETE)", summary)
        self.assertNotIn("%", summary)
        self.assertNotIn("State coverage :", summary)

    def test_legacy_json_keeps_outcome_breakdown(self):
        summary = self.summary({"total": 2, "masked": 1, "latent": 1})
        self.assertIn("Masked : 1 (50.0%)", summary)
        self.assertIn("Latent (State mismatch) : 1 (50.0%)", summary)
        self.assertNotIn("Unobservable", summary)
        self.assertNotIn("State coverage :", summary)

    def test_optional_counts_require_nonnegative_integers(self):
        for key in ("requested", "failed_attempts", "without_variables", "unobservable"):
            for value in (True, -1, 1.0, "1", None):
                with self.subTest(key=key, value=value):
                    with self.assertRaisesRegex(ValueError, key):
                        _validate_results([{
                            "name": "example", "injections": {"total": 1, key: value},
                        }])

    def test_count_relationships(self):
        for injections, field in (
            ({"total": 2, "requested": 1}, "requested"),
            ({"total": 1, "masked": 1, "unobservable": 1}, "unobservable"),
            ({"total": 1, "without_variables": 1, "latent": 1}, "without_variables"),
            ({"total": 1, "without_variables": 1, "unobservable": 1}, "without_variables"),
        ):
            with self.subTest(injections=injections):
                with self.assertRaisesRegex(ValueError, field):
                    _validate_results([{"name": "example", "injections": injections}])
