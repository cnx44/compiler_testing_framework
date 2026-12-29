# ASPIS Campaign Runner

This project compares a program compiled normally (the *Oracle*) with the same
program protected by ASPIS. It runs both binaries, measures execution time and
binary size, captures the program state at the end of the selected functions,
injects faults through GDB and classifies their effects.

It includes:

- a configuration language to describe campaigns;
- a curses TUI to create, edit, run and inspect campaigns;
- separate runners for the Oracle and ASPIS binaries;
- injectors for registers, memory and global variables;
- Python scripts executed inside GDB;
- text logs and JSON summaries that can also be used outside the TUI.

> ASPIS is not included: the runner uses an external installation through its
> `aspis.sh` script. The ASPIS plugins must be built with an LLVM version
> compatible with the selected `clang`, `opt` and `llvm-link`.

## Contents

- [Architecture](#architecture)
- [Campaign pipeline](#campaign-pipeline)
- [Installation](#installation)
- [Toolchain configuration](#toolchain-configuration)
- [Campaign file format](#campaign-file-format)
- [Fault injection modes](#fault-injection-modes)
- [Using the TUI](#using-the-tui)
- [Using the framework without the TUI](#using-the-framework-without-the-tui)
- [Output and interpretation of the results](#output-and-interpretation-of-the-results)
- [Timeouts](#timeouts)
- [Writing a test program](#writing-a-test-program)
- [Troubleshooting](#troubleshooting)
- [Tests](#tests)
- [Current limitations](#current-limitations)
- [Extending the project](#extending-the-project)

## Architecture

```text
      +--------------+  create / edit   +-----------+
      | front_end.py | ---------------> | .cfg file |
      +--------------+                  +-----------+
        ^          |                          |
        |          | toolchain                v
        |          | settings        +------------------+
        |          v                 | config_parser.py |
        |   +-------------+          +------------------+
        |   | Environment |                   |
        |   +-------------+                   | Campaign / RunnerTest
        |          |                          v
        |          |                   +-------------+
        |          +-----------------> | CampaignRun |
        |                              +-------------+
        |                                /         \
        |                               v           v
        |                    +--------------+   +-------------+
        |                    | OracleRunner |   | AspisRunner |
        |                    +--------------+   +-------------+
        |                                \         /
        |                                 v       v
        |                     native runs + GDB snapshots
        |                                     |
        |                                     v
        |                          +--------------------+   mismatch: log the
        |                          |   Baseline check   | -> error and skip
        |                          +--------------------+   the injections
        |                                     |
        |                                     v
        |                    +----------------------------------+
        |                    | BaseInjector.create_for_target() |
        |                    +----------------------------------+
        |                       /             |             \
        |                      v              v              v
        |              RegisterInjector MemoryInjector GlobalInjector
        |                       \             |             /
        |                        v            v            v
        |                         GDB scripts (ASPIS binary)
        |                                     |
        |                                     v
        |                             +----------------+
        |                             | Classification |
        |                             +----------------+
        |                                     |
        |                                     v
        |       +----------------------------------------------------+
        +------ | <config>.log + <config>_summary_<timestamp>.json   |
                +----------------------------------------------------+
```

### Main modules

| Module | Responsibility |
|---|---|
| `src/front_end.py` | TUI: file selection, configuration editor, toolchain settings and results viewer. |
| `src/source_symbols.py` | Finds functions, locals and globals with Tree-sitter for the symbol browser. |
| `src/grammar.lark` | Authoritative Lark grammar of the `.cfg` format. |
| `src/config_parser.py` | Parses the grammar into immutable dataclasses and resolves source paths. |
| `src/config_builder.py` | Writes the dataclasses back to the `.cfg` format; used by the editor. |
| `src/env.py` | Model of the external toolchain: ASPIS, LLVM, compiler and debugger. |
| `src/constants.py` | Shared defaults (the `5000 ms` timeout). |
| `src/campaign_runner.py` | Oracle/ASPIS builds, native runs, snapshots, measurements, baseline check, injection scheduling, classification and result files. |
| `src/injector.py` | Injector factory and classes, profiling, debugger launch, timeout and termination event. |
| `src/debug_output.py` | Parses the marker-delimited dumps printed by the GDB scripts. |
| `src/models.py` | `ExecutionState`, `ExecutionResult` and `TerminationEvent`. |
| `src/file_io.py` | Atomic file writes. |
| `src/gdb_scripts/` | Scripts loaded inside GDB for profiling, snapshots and bit flips. |
| `src/aspis_handlers.c` | Default handlers linked into the ASPIS binary, so that detections can be recognized. |
| `test/` | Unit tests and dynamic tests that start GDB. |
| `samples/` | Example source programs. |
| `report/` | Project report. |

`grammar.bnf` is a readable version of the grammar and is not loaded by the
program. If the two differ, `src/grammar.lark` is correct.

### Data model

The parser produces a `Campaign` containing one or more `RunnerTest` objects.
Each test contains its name, the sources to compile together, the data and
control-flow protection modes, the injection type, the per-process timeout, the
injection and measurement settings, the compiler flags, and the functions and
variables to observe or target.

These dataclasses are `frozen`, so a loaded configuration cannot be changed by
mistake during a campaign. The TUI works on a mutable `ConfigurationDraft` and
converts it to the final model only after validation.

## Campaign pipeline

For each `name:` block in the `.cfg` file, `CampaignRun.run_campaign()` performs
these steps:

1. Takes the first source in the list as the *entry source*. It determines the
   `.values` file and the source searched for global variables.
2. Reads the program arguments from the `.values` file, if it exists.
3. Compiles the Oracle in a temporary directory, runs it natively and takes a
   GDB snapshot of each configured function.
4. Does the same for the ASPIS binary.
5. If the test has injection targets, checks the fault-free baseline.
6. Computes the time and size differences, if overhead is measured.
7. Creates the injectors with `BaseInjector.create_for_target()`.
8. Profiles the target function and runs the injections of each injector in
   parallel. Failed attempts are retried one at a time.
9. Classifies the outcomes and rewrites the JSON summary.

The log is written at the end of the campaign. If a test fails, the error is
added to the log and the campaign continues with the next test. Temporary
directories are removed even after an exception.

### Reuse of builds

Within a campaign, tests reuse the Oracle binary and its fault-free results when
sources, compiler flags, program arguments, requested functions and variables,
measurement settings and timeout are the same. The ASPIS binary is reused when
the protection modes also match.

### Baseline check

Before injecting, the runner verifies that:

- all native repetitions of a binary produce the same `returncode`, `stdout` and
  `stderr`;
- the Oracle and ASPIS binaries produce the same `returncode`, `stdout` and
  `stderr`.

Otherwise it writes the differences to the log and skips the injections, because
those differences would be wrongly attributed to the faults. The test then has no
entry in the JSON summary. With a single native repetition, a non-deterministic
program can only be detected through the comparison between the two binaries.

### Oracle build

The command is equivalent to:

```text
<compiler> -g -O0 <sources...> <compiler_flags...> -o <temporary-binary>
```

The Oracle is the reference for both behaviour and performance. It is built with
debug symbols and without optimizations because the state capture relies on DWARF
information. The compiler flags of the test come after `-O0`, so an explicit
`-O2` overrides it. For C++ sources, `-lstdc++` is added unless the flags already
select or disable a C++ runtime.

Oracle and ASPIS should use the same LLVM version; otherwise the measured
overhead also includes the difference between the two compilers. For this
reason, if the Oracle compiler is the default `clang` and
`<LLVM bin directory>/clang` exists, that one is used instead of the `clang`
found in `PATH`. An explicit path such as `/usr/bin/clang` is respected.

### ASPIS build

The command is equivalent to:

```text
<aspis.sh> -g -o program --build-dir <temporary-dir> \
  [--llvm-bin <llvm-bin>] \
  <data-mode> <control-flow-mode> \
  <aspis_flags...> \
  <sources...> src/aspis_handlers.c \
  <compiler_flags...>
```

The configuration modes are translated as follows:

| Configuration | ASPIS option |
|---|---|
| `data_protection: eddi` | `--eddi` |
| `data_protection: seddi` | `--seddi` |
| `data_protection: fdsc` | `--fdsc` |
| `data_protection: none` | `--no-dup` |
| `control_flow_protection: cfcss` | `--cfcss` |
| `control_flow_protection: rasm` | `--rasm` |
| `control_flow_protection: inter-rasm` | `--inter-rasm` |
| `control_flow_protection: none` | `--no-cfc` |

EDDI duplicates data operations and inserts consistency checks; SEDDI (Selective
EDDI) applies them selectively; FDSC uses full duplication with selective
checking. CFCSS and RASM protect the control flow with signatures, and
`inter-rasm` extends RASM across functions. The exact behaviour depends on the
installed ASPIS version. `none` disables only the corresponding protection.

`src/aspis_handlers.c` is linked automatically and defines:

- `DataCorruption_Handler()`, which prints `Data corruption detected`;
- `SigMismatch_Handler()`, which prints `Control-flow signature mismatch`.

The injector uses these strings to recognize an ASPIS detection. The handlers are
weak symbols, so a test program can replace them, but this should be avoided:
apart from the default messages, only `DATA_CORRUPTION_DETECTED` and
`SIG_MISMATCH_DETECTED` are recognized, and with any other message the detections
are lost.

ASPIS runs inside the temporary directory, so relative paths in `-I`, `-L`,
`-include`, `-iquote`, `-isystem` and `--sysroot` are made absolute first. If the
file given to `-include` does not exist in the starting directory, the name is
left unchanged and the compiler looks for it in the include paths.

### Snapshots

A snapshot is taken just before the target function returns, while its locals
still exist. For each requested function, the script:

1. stops at the entry of the function;
2. uses the DWARF line table to find the highest source line of the function;
3. continues to that line or, if execution is already on it (for example in a
   one-line function), to the return instruction;
4. prints the state in sections marked `@@ARGS@@`, `@@LOCALS@@`, `@@GLOBALS@@`
   and `@@REGISTERS@@`.

Each function has its own variables and lengths. For example, with
`functions: [f(buf:4), g(buf:8)]` the log distinguishes `f.buf` from `g.buf`.

In an injected run, GDB prints the state at the same point and then lets the
program run to the end. The output printed after the function returns, for example
by its caller, is therefore compared with the Oracle as well.

A snapshot can fail if the function is never called, has been inlined or removed,
or lacks debug information.

The debugger is the `gdb` found in `PATH`. It is always started with `-nx`, so
that a personal `.gdbinit` cannot change the output to be parsed. The injection
scripts redirect the program's `stdout` and `stderr` to separate files, which
keeps GDB messages out of the comparison.

## Installation

### Prerequisites

- Python 3 with `curses` support, `pip` and `venv`;
- a compiled ASPIS installation;
- an LLVM toolchain (`clang`, `opt`, `llvm-link`) compatible with the ASPIS
  plugins;
- GDB with Python support.

On Linux the debugger may need permission to use `ptrace`. Containers and
sandboxes must allow GDB to start the program.

### Python environment

From the project root:

```shell
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The dependencies are `lark`, for the configuration grammar, and Tree-sitter with
its C, C++ and Rust grammars, for the symbol browser.

### Checking ASPIS manually

Before using the TUI, it is useful to try the external script directly:

```shell
/path/to/ASPIS/aspis.sh --llvm-bin /path/to/llvm/bin -o hello hello.c
```

If `opt` reports a wrong plugin API version, the directory given to `--llvm-bin`
and the plugins in `ASPIS/build/passes` come from incompatible LLVM versions.
Rebuild ASPIS with the chosen toolchain, or use the toolchain the plugins were
built with.

## Toolchain configuration

Start the TUI from the repository root:

```shell
python -m src.front_end
```

This step is required on first use. **Configure toolchain** contains:

| Field | Meaning |
|---|---|
| `Script ASPIS` | Path to the executable `aspis.sh`. |
| `LLVM bin directory` | Directory containing at least `clang`, `opt` and `llvm-link`. |
| `Oracle compiler` | Command used for the unprotected binary. With the value `clang`, the one in the LLVM bin directory is preferred (see [Oracle build](#oracle-build)). |
| `Additional ASPIS flags` | Options passed to `aspis.sh` for every test, for example `--coarse-grained`. |

Saving is refused if the ASPIS script is missing or not executable, if an LLVM
binary is missing, or if the Oracle compiler or GDB cannot be found.

The settings are saved in `.aspis-tui.json`, in the directory from which the TUI
was started:

```json
{
  "aspis_path": "/path/to/ASPIS/aspis.sh",
  "llvm_path": "/path/to/llvm/bin",
  "vanilla_compiler": "clang",
  "aspis_flags": []
}
```

### Command line and environment variables

```shell
python -m src.front_end \
  --aspis-path /path/to/ASPIS/aspis.sh \
  --llvm-path /path/to/llvm/bin \
  --compiler clang \
  --aspis-flags='--coarse-grained'
```

| CLI option | Environment variable |
|---|---|
| `--aspis-path` | `ASPIS_PATH` |
| `--llvm-path` | `ASPIS_LLVM_PATH` |
| `--compiler` | `ASPIS_COMPILER` |
| `--aspis-flags` | `ASPIS_FLAGS` |

Command line options take precedence over environment variables, which take
precedence over the saved file. Write `--aspis-flags=...` with the equals sign,
because the value starts with a dash.

ASPIS options are different from compiler flags: `--coarse-grained` belongs to
the toolchain, while `-lm`, `-O2` and `-DTRACE=1` belong to a single test.

## Campaign file format

The authoritative definition is `src/grammar.lark`. The order of the fields is
fixed. A file contains one or more consecutive tests, with no separator needed
between them; blank lines are allowed and comments are not.

```text
name: <name>
programs: [<source>, ...]
data_protection: eddi | seddi | fdsc | none
control_flow_protection: cfcss | rasm | inter-rasm | none
[timeout_ms: <positive integer>]
[execution_repetitions: <positive integer>]
[measure_overhead: true | false]
[measurement_repetitions: <positive integer>]
[compiler_flags: [<flag>, ...]]
[injection: register [data_only: true | false] | memory | global]
[functions: [<function>[([@]<variable>[:<length>], ...)], ...]]
```

The outer square brackets around a whole line mark an optional field.

### Fields and defaults

| Field | Required | Default | Notes |
|---|:---:|---|---|
| `name` | yes | — | Letters, digits, `_` and `-`; no spaces. |
| `programs` | yes | — | One or more `.c`, `.cpp` or `.rs` paths (see [Current limitations](#current-limitations) for Rust). |
| `data_protection` | yes | — | `eddi`, `seddi`, `fdsc` or `none`. |
| `control_flow_protection` | yes | — | `cfcss`, `rasm`, `inter-rasm` or `none`. |
| `timeout_ms` | no | `5000` | Limit for each single process. |
| `execution_repetitions` | no | `1` | Number of injections for each injector. |
| `measure_overhead` | no | `true` | Enables the time and size comparison. |
| `measurement_repetitions` | no | `execution_repetitions` | Number of timed runs, independent of the injections. |
| `compiler_flags` | no | `[]` | Comma-separated flags, passed to both builds. |
| `injection` | no | `register data_only: false` | Fault injection mode. |
| `functions` | no | `[main]` | Functions to observe and inject. |

These are the parser defaults for omitted fields. The TUI editor instead proposes
`100` execution repetitions and `-lm` for a new configuration, and saves them
explicitly.

### Source paths

Paths without spaces can be written without quotes:

```text
programs: [../sources/main.c, ../sources/helper.cpp]
```

Otherwise use a JSON string with double quotes:

```text
programs: ["/data/source files/main.c"]
```

Relative paths are resolved from the directory of the `.cfg` file, not from the
current directory. The TUI saves absolute, quoted paths.

All the sources of a test are compiled and linked into one program. This is
different from a batch, which creates an independent test for each file.

### Compiler flags

```text
compiler_flags: [-O2, -lm, -DTRACE=1, -I../include]
```

Each flag is a token without spaces, commas or square brackets.

### Functions and variables

Valid examples:

```text
functions: [main]
functions: [main(result), work(buffer:128, length), helper]
functions: [work(buffer:length, length)]
functions: [main(@counter)]
functions: []
```

The list defines the functions to snapshot, the functions to inject, and the
variables to compare and possibly corrupt. `memory` injection targets the
variables without `@`, `global` injection those with `@`. All the listed
variables are compared, whatever the injection mode.

`buffer:128` sets a length of 128 elements. `buffer:length` reads the length from
the variable `length` when the program is stopped in the debugger. Without a
length, a static array is used in full, while a pointer or a scalar counts as one
element. The length of a static array must not exceed its size.

`functions: []` creates no injectors, so only the overhead is measured. Omitting
the field is not the same, because the default target is `main`.

Function and variable names must be simple C identifiers. If no variable suitable
for the injection mode is selected, the target is chosen at random (see
[Fault injection modes](#fault-injection-modes)).

### Examples

A complete test:

```text
name: protected-memory
programs: ["/path/to/samples/memory.c"]
data_protection: eddi
control_flow_protection: cfcss
timeout_ms: 8000
execution_repetitions: 100
measure_overhead: true
measurement_repetitions: 20
compiler_flags: [-lm]
injection: memory
functions: [main(arr, sum)]
```

A campaign with more tests:

```text
name: registers
programs: [../sources/app.c, ../sources/math.c]
data_protection: eddi
control_flow_protection: cfcss
execution_repetitions: 50
compiler_flags: [-lm]
injection: register data_only: false
functions: [main(result)]

name: buffer
programs: [../sources/buffer.c]
data_protection: seddi
control_flow_protection: rasm
timeout_ms: 10000
execution_repetitions: 25
injection: memory
functions: [process(data:256, size)]

name: global-counter
programs: [../sources/global.c]
data_protection: fdsc
control_flow_protection: inter-rasm
execution_repetitions: 25
injection: global
functions: [main(@counter)]
```

### Program arguments: the `.values` file

If the first source is `program.c`, the runner looks for `program.values` in the
same directory:

```text
args[1] = first
args[2] = 42
args[3] = value with spaces
```

The arguments are sorted by index and each value is passed as a single argument.
Quotes are not removed and lines with a different format are ignored. Indexes
should be consecutive: a gap is not kept, so the following arguments move back.
The same arguments are used for every execution of the test.

From Python, a list passed as `run_campaign(args=[...])` replaces the `.values`
files for all the tests of the campaign.

See [Current limitations](#current-limitations) for programs that access `argv`
under data protection.

## Fault injection modes

`BaseInjector` implements what all the injectors share, and the
`create_for_target()` factory returns the injectors needed by the configuration.

### Profiling

Before its first injection, each injector profiles the target function once. The
profiler stops at the entry of the function, counts the instructions executed up
to its last source line and lists the registers that appear in its disassembly. A
called function counts as a single step. The result is shared by all the
repetitions.

Each injection starts a new process, stops after a random number of these steps
and flips one bit. The random seed is not saved.

### Register injection

```text
injection: register data_only: false
```

Flips a random bit of one of the registers used by the function. Stack pointer,
frame pointer and program counter can also be hit, which makes crashes and
control-flow errors more likely.

With `data_only: true`, stack pointer, frame pointer, program counter and the main
ABI registers used for pointers and arguments are excluded. If none is left, a
predefined set is used. The excluded registers are defined for x86-64, AArch64,
ARM and RISC-V.

### Memory injection

```text
injection: memory
functions: [work(buffer:128)]
```

Creates one injector for each selected local variable and flips a random bit in a
random byte of it. For a pointer, the fault hits the pointed data. If GDB cannot
resolve the variable at the chosen instruction, the attempt fails and is retried.

Without selected variables, a single injector hits a random byte of the stack
frame.

### Global injection

```text
injection: global
functions: [main(@counter)]
```

Creates one injector for each variable marked with `@`. Without any, each
injection picks a random global among those defined in the entry source. The bit is
always in the first eight bytes of the variable, so for a large array only the
first elements are hit.

### Number of injections

| Mode | Requested injections |
|---|---|
| `register` | `execution_repetitions` × functions |
| `memory`, `global` | `execution_repetitions` × selected variables of that kind; a function without any counts as one |

The injections of one injector run in parallel. An attempt that ends with
`INTERNAL_ERROR` or an exception is not classified: it is retried serially, up to
`execution_repetitions` times for each injector. If this is not enough, the log
reports `Injection campaign incomplete` and the TUI marks the test as
`INCOMPLETE`; the results collected so far are kept.

## Using the TUI

```shell
source .venv/bin/activate
python -m src.front_end
```

Common keys:

- `↑` / `↓` or `j` / `k`: move or scroll;
- `←` / `→` or `h` / `l`: change test or result;
- `Enter`: open or confirm;
- `Space`: toggle an item in a multiple selection;
- `Esc`: go back;
- `:q`: exit the application from any screen.

In the file picker, `h` goes to the parent directory. `s` selects the current
directory when a directory is requested, and all the listed files when several
files can be selected. In text fields, `Ctrl-U` clears the value.

### Run campaign

Select one or more `.cfg` files; they are executed one after the other with the
active toolchain. During a campaign the TUI shows the current test and phase and
the injection progress. At the end it opens the summary or, if no test produced
results, the full log.

An invalid `.cfg` file shows a message, and the error is also appended to its
`.log` file as `ERROR: CONFIGURATION`.

In the summary:

- `←` / `→` changes test;
- `s` opens the executions classified as SDC;
- `t` opens those classified as Latent;
- `g` opens the campaign log, only right after a run;
- `Esc` goes back.

`Unobservable` executions are only counted; the reasons are in the JSON file. If
no variable was selected, Latent shows `N/A`.

### Create configuration

The form contains the fields of the grammar. **Validate and save** checks them,
then asks for the directory and the name of the `.cfg` file. Errors return to the
form without losing the values, and replacing an existing file requires
confirmation.

**Source files** offers three choices:

- **Select files**: an independent test for each file;
- **Link files together**: a single program built from all the files;
- **Batch directory**: an independent test for each source directly inside a
  directory. Subdirectories are not scanned.

With independent tests, the name of the source is appended to the test name: with
the name `experiment`, `alpha.c` and `beta.cpp` become `experiment-alpha` and
`experiment-beta`.

Data protection, control-flow protection and fault injection accept more than one
value. The TUI generates one test for each combination, for each program.

### Selecting functions and variables

**Functions/variables** lists the source files with their current scope, which is
`main` by default. For each file:

- **Browse source symbols** analyzes the source with
  [Tree-sitter](https://tree-sitter.github.io/py-tree-sitter/), without compiling
  it. Select the functions, then their parameters and locals or the globals
  (`@name`). The resulting text can be edited, for example to add a length:
  `main(x:4, @G)`;
- **Enter manually** edits the scope as text;
- **Reset to main** restores the default.

**Use main for all files** applies `main` to every file. **Done** or `Esc` closes
the menu and keeps the changes. The scope is shared by all the combinations
generated for that file.

The analysis is purely syntactic. Unexpanded macros, overloads, namespaces,
classes, templates and Rust `impl` blocks may need manual input; omitted symbols
are reported. A symbol listed here is not guaranteed to be visible to the
debugger at the moment of the injection.

### Edit configuration

Opens an existing `.cfg` file and, if it contains more tests, asks which one to
edit. The updated file is validated before saving. **Delete test** removes the
test after confirmation; the last test of a file cannot be deleted. Selecting
several modes or sources replaces the test with the generated combinations.

### View campaign results

Opens a JSON summary produced by a previous campaign, without running it again.
The log is not included in the JSON, so `g` is not available here.

## Using the framework without the TUI

There is no command for headless execution, but the modules can be used from
Python, starting from the repository root:

```python
from pathlib import Path

from src.campaign_runner import CampaignRun
from src.config_parser import parse_runner_config
from src.env import Environment

config = Path("/path/to/campaign.cfg").resolve()
campaign = parse_runner_config(config)
environment = Environment(
    aspis_path="/path/to/ASPIS/aspis.sh",
    llvm_path="/path/to/llvm/bin",
)

runner = CampaignRun(campaign, environment, config.with_suffix(".log"))
runner.run_campaign()
print("\n".join(runner.log))
```

`~` is not expanded in `aspis_path`, so pass a full path. Relative paths in the
compiler flags are resolved from the current directory: the TUI moves to the
directory of the `.cfg` file before running, a script must do it on its own.

## Output and interpretation of the results

Running `campaign.cfg` creates two files in the same directory:

```text
campaign.log
campaign_summary_YYYYMMDD_HHMMSS_microseconds.json
```

The log is meant for diagnosis and is overwritten by each run of the campaign.
Each run has its own JSON file, which is rewritten after every completed test and
can therefore be read while the campaign is running. Failed tests appear only in
the log.

An extract of the log:

```text
RUN NAME: protected-memory
Sources: /path/to/samples/memory.c
Compiler flags: -lm
Execution repetitions: 100
Per-process timeout: 8000 ms
Args: (none)
Injection result: ...
Comparison:
returncode: OK
  oracle: 0
  aspis: 0
stdout: OK
  oracle: 'Sum: 1900'
  aspis: 'Sum: 1900'
stderr: OK
  oracle: ''
  aspis: ''
measurements:
  measurement_repetitions: oracle=20, aspis=20
  execution_time_standard_error_seconds: oracle=..., aspis=...
  execution_time_seconds: oracle=... s, aspis=... s, difference=... s (...%)
  binary_size_bytes: oracle=... bytes, aspis=... bytes, difference=... bytes (...%)
variables:
  OK arr: oracle={0, 10, 20, ...} aspis={0, 10, 20, ...}
  OK sum: oracle=1900 aspis=1900
```

The comparison refers to the fault-free runs. `OK` means that Oracle and ASPIS
agree, `DIFF` that they differ, `UNOBSERVABLE` that the variable could not be
read. A line starting with `ERROR:` reports a failed test or an incomplete
injection campaign.

### Oracle/ASPIS comparison

For each binary the JSON contains:

- `returncode`, `stdout`, `stderr`: result of the last native run, with leading
  and trailing whitespace removed from the output;
- `execution_time_seconds`: mean wall-clock time;
- `execution_time_samples_seconds`: all the samples;
- `execution_time_stddev_seconds`: sample standard deviation;
- `execution_time_standard_error_seconds`: standard error of the mean;
- `measurement_repetitions`: number of native runs;
- `binary_size_bytes`: size of the executable on disk;
- `snapshots`: variables and registers of each function;
- `variables`, `registers`: the same data merged over all the functions.

`difference` contains, for time and size:

```text
absolute = ASPIS - Oracle
percent  = (ASPIS - Oracle) / Oracle × 100
```

A positive percentage is an overhead. If the Oracle value is zero, the percentage
is `null` in the JSON and `n/a` in the TUI.

With `measure_overhead: false`, each binary runs natively only once, `difference`
is empty and the TUI shows `n/a`. The number of injections does not change.

The time covers only the native execution, not compilation, debugger startup,
profiling or injections. For very short programs, process launch and scheduling
dominate the measurement: use a longer program and more repetitions, and consider
the standard deviation as well as the mean. The binary size includes debug
symbols, so it is meaningful only between builds made in the same environment.

### Classification of the injections

The termination event is determined first, checking in this order:

| Event | Meaning | Counted as |
|---|---|---|
| `TIMEOUT` | The run exceeded `timeout_ms`. | Timeout |
| `ASPIS_DATA` | The data corruption handler was called. | ASPIS Data |
| `ASPIS_CF` | The control-flow mismatch handler was called. | ASPIS CF |
| `CRASHED` | GDB reported a signal, such as SIGSEGV or SIGILL. | Crash |
| `INTERNAL_ERROR` | GDB failed, or the state could not be extracted. | Not counted: the attempt is retried |
| `RETURNED` | None of the above. | Classified below |

`INTERNAL_ERROR` also covers a fault that makes the program exit before the
snapshot, without a signal or an ASPIS detection. These executions do not appear
in the percentages, only in `failed_attempts`.

A `RETURNED` execution gets the first outcome that applies:

| Outcome | Condition |
|---|---|
| `SDC` | `stdout` or `stderr` differs from the Oracle. |
| `Unobservable` | The output agrees, but a selected variable is unreadable in one of the snapshots, or its value already differs between Oracle and ASPIS without faults. |
| `Latent` | The output agrees and at least one selected variable differs after the injection. |
| `Masked` | The output and all the selected variables agree. |

SDC means *Silent Data Corruption*: the fault changed the output and ASPIS did not
report it.

When reading the results, consider that:

- without selected variables only the output is compared, so Latent is always zero
  and a fault that changes only the internal state counts as Masked;
- registers are saved for diagnosis but not compared;
- exit codes are compared only in the baseline check;
- two hexadecimal addresses are always considered equal, because the two binaries
  have different layouts. This can hide a corrupted pointer; to compare the
  pointed data, select the pointer with a length, as in `buffer:128`.

### JSON structure

```json
[
  {
    "name": "protected-memory",
    "timeout_ms": 8000,
    "oracle": {
      "stdout": "Sum: 1900",
      "stderr": "",
      "returncode": 0,
      "execution_time_seconds": 0.0012,
      "execution_time_samples_seconds": [0.0011, 0.0013],
      "execution_time_stddev_seconds": 0.00014,
      "execution_time_standard_error_seconds": 0.0001,
      "measurement_repetitions": 2,
      "binary_size_bytes": 18432,
      "variables": {"sum": "1900"},
      "registers": {"rax": "0x0"},
      "snapshots": {
        "main": {
          "variables": {"sum": "1900"},
          "registers": {"rax": "0x0"}
        }
      }
    },
    "aspis": {},
    "difference": {
      "execution_time_seconds": {"absolute": 0.0008, "percent": 66.67},
      "binary_size_bytes": {"absolute": 4096, "percent": 22.22}
    },
    "injections": {
      "total": 100,
      "requested": 100,
      "failed_attempts": 2,
      "without_variables": 0,
      "masked": 38,
      "latent": 5,
      "unobservable": 2,
      "sdc": 10,
      "timeout": 2,
      "crash": 8,
      "aspis_data": 25,
      "aspis_cf": 10,
      "sdc_states": [],
      "latent_states": [],
      "unobservable_states": []
    }
  }
]
```

The values are only illustrative. `aspis` has the same structure as `oracle` and
is left empty here for brevity, like the state lists.

- `total`: classified injections; it is the sum of all the outcomes.
- `requested`: configured injections. If it is greater than `total`, the test is
  incomplete.
- `failed_attempts`: failed attempts, including those recovered by a retry.
- `without_variables`: injections in functions without selected variables.
- `sdc_states`, `latent_states`: full state of each of those executions.
- `unobservable_states`: for each execution, the function and the reason for each
  variable.

## Timeouts

`timeout_ms` limits **each single process**, not the whole campaign. It applies to
native runs, GDB snapshots, profiling and injections, but not to compilation. A
GDB timeout includes the work of the debugger, which can take longer on a busy
machine.

A timeout during a native run or a snapshot stops the test and is reported as an
`ERROR` in the log. During profiling it counts as a failed attempt. During an
injection it is a `Timeout` outcome.

## Writing a test program

- Print a result that depends on the computation. Without output, silent data
  corruptions cannot be detected.
- Keep the program deterministic: times, random values or printed addresses make
  the baseline check fail.
- Put each statement on its own line. Faults are never injected in the code on the
  last source line of the target function.
- Do not use files with a fixed path: injections run in parallel and would
  interfere with each other.
- Do not read from `stdin`, which is connected to `/dev/null`. Write the input in
  the source or pass it through the `.values` file.
- Do not redefine `DataCorruption_Handler` and `SigMismatch_Handler` (see
  [ASPIS build](#aspis-build)).

## Troubleshooting

### `undefined reference to acos`, `sqrt` or `pow`

The math library is not linked. Add `compiler_flags: [-lm]`.

### `Environment.aspis_path must point to an ASPIS script`

Correct **Script ASPIS** in **Configure toolchain**.

### `Wrong API version on plugin ... Got version X, supported version is Y`

The ASPIS plugins and `opt` come from different LLVM versions. Set the right
**LLVM bin directory**, or rebuild ASPIS with that LLVM installation.

### `Native baseline mismatch ... fault injection skipped`

The program is not deterministic, or ASPIS changes its behaviour even without
faults. The `Baseline diagnostics` lines just above in the log show which field
differs.

### `Debug snapshot failed`

Check that:

- the function is actually called with the chosen arguments;
- its name matches the debug symbol;
- its last source line is reached during the execution;
- the protected binary runs correctly on its own.

### `Injection campaign incomplete`

Too many attempts failed. The `Failed attempts` line in the log contains the last
error. Common causes are a variable that is not visible at the chosen
instructions, a length greater than the size of the array, or a function with no
instruction before its last source line.

### GDB exits with code `127` or `ptrace` is denied

This is usually caused by the environment. Check the `ptrace` permissions, the
container or sandbox policy and the dynamic loader.

### Too many timeouts

The fault may have caused an infinite loop, but the limit may also be too low for
the debugger. Increase `timeout_ms` before attributing the timeouts to the faults.

### `No global variables found to inject`

Specify a global explicitly, as in `functions: [main(@counter)]`, or check that
the first source listed in `programs` defines one.

### `Source file(s) not found`

Relative paths are resolved from the directory of the `.cfg` file. Use double
quotes for paths with spaces.

## Tests

From the repository root:

```shell
source .venv/bin/activate
python -m unittest discover -s test -p 'test_*.py' -v
```

`test/test_dynamic_inference.py` compiles small programs and starts GDB, so it can
fail where `ptrace` is not allowed even when the other tests pass.

`test/tui_smoke.py` is an optional check of the TUI in a real terminal. It is not
part of the suite and requires `pexpect`:

```shell
python test/tui_smoke.py [--campaign]
```

## Current limitations

- Rust sources are accepted by the parser and by the symbol browser, but only
  `.c` and `.cpp` files are compiled. A Rust-only test is rejected.
- In the ASPIS tests that accessed `argv`, EDDI and FDSC failed during compilation
  and SEDDI failed during the snapshot.
- Function names must be simple identifiers, so scoped C++ names such as
  `calc::twice` cannot be selected. Methods, templates and overloads can be
  ambiguous in GDB.
- The return point is approximated by the highest DWARF line of the function. It
  may not be reached, for example after an early return.
- The instruction, register and bit are chosen at random without saving a seed, so
  a single injection cannot be reproduced.
- Executions that end with `INTERNAL_ERROR` are left out of the sample, even when
  the error was caused by the fault.
- Oracle and ASPIS timings are taken in two sequential blocks, without warm-up.
- Compilation has no timeout.
- Memory injection and register filtering depend on the debug information and on
  the target ABI.

## Extending the project

### Add an injection mode

1. Add the configuration dataclass to `config_parser.py`.
2. Extend `grammar.lark` and `RunnerConfigTransformer`.
3. Update `config_builder.py`, so that saving and reopening a test preserves the
   new mode.
4. Add the choice to the TUI editor.
5. Write the GDB script. Use `start_at_function()` to reach the target and
   `continue_and_dump_state()` to save the state and resume the program; print an
   error with the `[FATAL]` prefix if the fault cannot be applied.
6. Create a subclass of `BaseInjector` with `setup()` and `gdb_script`, and
   register it in `create_for_target()`.
7. Add tests for the parser, the factory and the classification.

`CampaignRun` should not need to know the new injector: it asks the factory for
the objects and uses only the common interface.

### Add a protection mode

1. Add the mode to `DataProtectionMode` or `ControlFlowMode` in
   `config_parser.py` and to the matching token in `grammar.lark`.
2. Map it to its `aspis.sh` option in `campaign_runner.py`.
3. Add it to `DATA_MODES` or `CONTROL_MODES` in `front_end.py`.

### Add a metric

1. Collect it in `ProgramRunner.compile()` or `execute()` and store it in
   `self.results`.
2. Compare it in `_measurement_differences()` and print it in
   `_measurement_lines()`.
3. Show it in the TUI summary.
4. Test the absolute value, the percentage and the case where the Oracle value is
   zero.

### Change the grammar

Always update together `src/grammar.lark`, the transformer and dataclasses in
`src/config_parser.py`, the serializer in `src/config_builder.py`, the form in
`src/front_end.py`, and the parsing and round-trip tests. A configuration saved by
the TUI must always be accepted by the parser that runs the campaigns.
