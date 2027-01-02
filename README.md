# ASPIS Campaign Runner

Run fault injection campaigns on C and C++ programs built with ASPIS. The runner
uses GDB to simulate faults and compares the results with an unprotected build
(the Oracle). It can also measure the runtime and size of both binaries.

## Prerequisites

- Python 3.10 or later with `pip` and `curses`.
- GDB with Python support, available on your `PATH` and able to launch locally
  compiled binaries on your platform.
- A built copy of [ASPIS](https://github.com/HEAPLab/ASPIS) with an executable
  `aspis.sh` script.
- An LLVM toolchain compatible with the ASPIS plugins, with `clang`, `opt`, and
  `llvm-link` in the same directory.

## Installation and startup

```sh
git clone https://github.com/cnx44/compiler_testing_framework.git
cd compiler_testing_framework
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m src.front_end
```

In **Configure toolchain**, set **Script ASPIS** to the path to `aspis.sh`
and **LLVM bin directory** to LLVM's `bin` directory. Leave **Oracle compiler**
set to `clang` to use the compiler from the same toolchain. Select
**Save settings** to store the configuration in `.aspis-tui.json`.

## Run your first campaign

Save this example as `demo.cfg` in the repository root.

```text
name: demo
programs: [samples/registers.c]
data_protection: eddi
control_flow_protection: cfcss
execution_repetitions: 5
injection: register
functions: [main]
```

1. Open **Run campaign** and select `demo.cfg`.
2. Review the summary when the campaign finishes. The runner writes `demo.log`
   and `demo_summary_*.json` next to the `.cfg` file. Use
   **View campaign results** to reopen the JSON summary.
3. To run a campaign on your own source files, choose **Create configuration**.
   Use **Edit configuration** to update an existing `.cfg` file. Relative source
   paths are resolved from the directory containing the `.cfg` file.
