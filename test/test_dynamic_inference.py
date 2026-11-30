import unittest
import tempfile
import subprocess
from pathlib import Path
from unittest.mock import patch, Mock

from src.injector import MemoryInjector
from src.models import ExecutionState
from src.env import Environment
from src.campaign_runner import OracleRunner

class TestDynamicInference(unittest.TestCase):
    def test_snapshot_of_one_line_main_keeps_registers(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "main.c"
            source.write_text("int main(void) { int x = 1; return x - 1; }\n")
            runner = OracleRunner(Environment(), debugger="gdb")
            try:
                runner.compile([str(source)])
                snapshot = runner._debug_snapshot([])
                self.assertTrue(snapshot["registers"])
            finally:
                runner.cleanup()

    def test_dynamic_inference_static_array(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            src_file = Path(temp_dir) / "main.c"
            src_file.write_text("""
void work() {
    int arr[12];
    for(int i=0; i<12; i++) arr[i] = i;
}
int main() {
    work();
    return 0;
}
""")
            exe_file = Path(temp_dir) / "prog"
            # Compile with debug symbols!
            subprocess.run(["gcc", "-g", str(src_file), "-o", str(exe_file)], check=True)
            
            injector = MemoryInjector(
                env=Environment(),
                target_bin=str(exe_file), 
                target_src=str(src_file), 
                target_func="work",
                payload_ptr="arr"
            )
            
            # Mock profile_target to avoid running the profiling script
            injector.profile_target = Mock(return_value={"MAX_STEPS": "2"})
            
            captured_stdout = injector.run().state.debugger_output

            # Assertions
            self.assertIn("[DIAG] Inferred static array length: 12 elements", captured_stdout)
            self.assertIn("Total payload size: 48 bytes", captured_stdout)

    def test_dynamic_inference_single_variable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            src_file = Path(temp_dir) / "main.c"
            src_file.write_text("""
void work() {
    double my_var = 3.14;
}
int main() {
    work();
    return 0;
}
""")
            exe_file = Path(temp_dir) / "prog"
            subprocess.run(["gcc", "-g", str(src_file), "-o", str(exe_file)], check=True)
            
            injector = MemoryInjector(
                env=Environment(),
                target_bin=str(exe_file), 
                target_src=str(src_file), 
                target_func="work",
                payload_ptr="my_var"
            )
            
            injector.profile_target = Mock(return_value={"MAX_STEPS": "2"})
            
            captured_stdout = injector.run().state.debugger_output

            self.assertIn("Defaulting to 1 element.", captured_stdout)
            self.assertIn("Total payload size: 8 bytes", captured_stdout)

    def test_memory_injection_hits_variables_smaller_than_a_word(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            src_file = Path(temp_dir) / "main.c"
            src_file.write_text("""
void work() {
    char c[3] = {1, 2, 3};
    c[0] += c[1] + c[2];
}
int main() {
    work();
    return 0;
}
""")
            exe_file = Path(temp_dir) / "prog"
            subprocess.run(["gcc", "-g", str(src_file), "-o", str(exe_file)], check=True)

            injector = MemoryInjector(
                env=Environment(),
                target_bin=str(exe_file),
                target_src=str(src_file),
                target_func="work",
                payload_ptr="c",
            )
            injector.profile_target = Mock(return_value={"MAX_STEPS": "2"})

            output = injector.run().state.debugger_output

            self.assertIn("Total payload size: 3 bytes", output)
            # The bit lands inside c, not in the stack-frame fallback.
            self.assertIn("Strategy: Config Bounds (c + ", output)

if __name__ == "__main__":
    unittest.main()
