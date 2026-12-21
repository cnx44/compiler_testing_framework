import io
import os
import runpy
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, call, patch


SCRIPT = Path(__file__).resolve().parents[1] / "src" / "gdb_scripts" / "inject_memory.py"


def gdb_type(code, size, element_type=None):
    value_type = Mock(code=code, sizeof=size)
    value_type.strip_typedefs.return_value = value_type
    value_type.target.return_value = element_type
    return value_type


def pointer_value(address, value_type):
    class Address(int):
        pass

    value = Address(address)
    value.type = value_type
    return value


class TestMemoryTarget(unittest.TestCase):
    def setUp(self):
        self.gdb = Mock(TYPE_CODE_PTR=1, TYPE_CODE_ARRAY=2)
        self.gdb.newest_frame.return_value.name.return_value = "work"
        self.inferior = self.gdb.selected_inferior.return_value
        self.inferior.read_memory.return_value = b"\x00"
        self.utils = Mock()
        self.scalar_type = gdb_type(3, 1)
        self.pointer_type = gdb_type(self.gdb.TYPE_CODE_PTR, 8, self.scalar_type)
        self.array_type = gdb_type(self.gdb.TYPE_CODE_ARRAY, 3, self.scalar_type)
        self.array_value = Mock(type=self.array_type, address=pointer_value(0x2000, self.pointer_type))

    def run_script(self, expressions, **environment):
        def evaluate(expression):
            value = expressions[expression]
            if isinstance(value, Exception):
                raise value
            return value

        self.gdb.parse_and_eval.side_effect = evaluate
        env = {"TARGET_FUNC": "work", "MAX_STEPS": "3", "DATA_ONLY_MODE": "1", **environment}
        output = io.StringIO()
        with (
            patch.dict(sys.modules, {"gdb": self.gdb, "gdb_utils": self.utils}),
            patch.object(sys, "path", sys.path.copy()),
            patch.dict(os.environ, env, clear=True),
            patch("random.randint", return_value=2),
            patch("random.randrange", side_effect=lambda bound: bound - 1),
            redirect_stdout(output),
        ):
            runpy.run_path(str(SCRIPT))
        return output.getvalue()

    def assert_fatal_without_write(self, output, message):
        self.assertIn("[FATAL]", output)
        self.assertIn(message, output)
        self.inferior.write_memory.assert_not_called()
        self.utils.continue_and_dump_state.assert_not_called()
        self.gdb.execute.assert_called_with("quit")

    def test_explicit_pointer_and_length_are_resolved_after_stepping(self):
        calls = Mock()
        calls.attach_mock(self.gdb.execute, "execute")
        calls.attach_mock(self.gdb.parse_and_eval, "evaluate")
        output = self.run_script(
            {"buffer": pointer_value(0x3000, self.pointer_type), "size": 3},
            PAYLOAD_PTR="buffer", LENGTH_VAR="size", DATA_ONLY_MODE="0",
        )
        self.assertEqual(calls.mock_calls[3:6], [
            call.execute("nexti 2", to_string=True), call.evaluate("buffer"), call.evaluate("size"),
        ])
        self.inferior.write_memory.assert_called_once_with(0x3002, b"\x80")
        self.utils.continue_and_dump_state.assert_called_once_with()
        self.assertIn("Strategy: Config Bounds (buffer + 2)", output)

    def test_array_infers_extent_and_can_hit_the_last_byte(self):
        output = self.run_script({"buffer": self.array_value}, PAYLOAD_PTR="buffer")
        self.assertIn("Inferred static array length: 3 elements", output)
        self.inferior.write_memory.assert_called_once_with(0x2002, b"\x80")

    def test_explicit_lookup_failure_does_not_use_registers(self):
        output = self.run_script({"buffer": ValueError("buffer optimized out")}, PAYLOAD_PTR="buffer")
        self.assert_fatal_without_write(output, "buffer optimized out")
        self.gdb.parse_and_eval.assert_called_once_with("buffer")

    def test_length_lookup_failure_does_not_use_registers(self):
        output = self.run_script(
            {"buffer": self.array_value, "length": ValueError("length unavailable")},
            PAYLOAD_PTR="buffer", LENGTH_VAR="length",
        )
        self.assert_fatal_without_write(output, "length unavailable")
        self.assertEqual(self.gdb.parse_and_eval.call_args_list, [call("buffer"), call("length")])

    def test_invalid_array_lengths_are_rejected(self):
        for length, diagnostic in [(0, "nonpositive length"), (-1, "nonpositive length"), (4, "has 3 elements")]:
            with self.subTest(length=length):
                self.gdb.reset_mock()
                self.utils.reset_mock()
                output = self.run_script(
                    {"buffer": self.array_value, "length": length}, PAYLOAD_PTR="buffer", LENGTH_VAR="length",
                )
                self.assert_fatal_without_write(output, diagnostic)
                self.inferior.read_memory.assert_not_called()

    def test_null_pointer_is_rejected(self):
        output = self.run_script({"buffer": pointer_value(0, self.pointer_type)}, PAYLOAD_PTR="buffer")
        self.assert_fatal_without_write(output, "invalid memory address")
        self.inferior.read_memory.assert_not_called()

    def test_unreadable_selected_byte_is_fatal(self):
        self.inferior.read_memory.side_effect = [b"\x00", ValueError("cannot access memory")]
        output = self.run_script({"buffer": self.array_value}, PAYLOAD_PTR="buffer")
        self.assert_fatal_without_write(output, "cannot access memory")
        self.assertEqual(self.inferior.read_memory.call_args_list, [call(0x2000, 1), call(0x2002, 1)])

    def test_caller_variable_is_not_selected_after_leaving_target(self):
        self.gdb.newest_frame.return_value.name.return_value = "main"
        output = self.run_script({"buffer": self.array_value}, PAYLOAD_PTR="buffer")
        self.assert_fatal_without_write(output, "Execution left 'work'")
        self.gdb.parse_and_eval.assert_not_called()

    def test_untargeted_injection_uses_stack(self):
        output = self.run_script({"(unsigned long long)$sp": 0x3000, "(unsigned long long)$fp": 0x3010})
        self.assertIn("Strategy: Safe Stack Bounds", output)
        self.inferior.write_memory.assert_called_once_with(0x300F, b"\x80")


if __name__ == "__main__":
    unittest.main()
