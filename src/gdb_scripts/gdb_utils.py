import gdb
import os
import re


def get_end_line(entry_func="main"):
    """Use the highest DWARF line in the function's address range."""
    try:
        func_addr = int(gdb.parse_and_eval(f"&{entry_func}"))
        block = gdb.block_for_pc(func_addr)
        if block:
            start_pc = block.start
            end_pc = block.end
            sym = gdb.lookup_global_symbol(entry_func)
            if sym is None and hasattr(gdb, "lookup_static_symbol"):
                sym = gdb.lookup_static_symbol(entry_func)
            lines = set()
            if sym and sym.symtab:
                for entry in sym.symtab.linetable():
                    if start_pc <= entry.pc < end_pc:
                        lines.add(entry.line)
            if lines:
                return max(lines)
    except Exception:
        pass
    return -1


def run_to_function(entry_func="main"):
    breakpoint = gdb.Breakpoint(entry_func)
    gdb.execute("run")
    breakpoint.delete()


def continue_to_function_return(entry_func="main"):
    """Return whether execution stopped at the function's return point."""
    return_line = get_end_line(entry_func)
    if return_line == -1:
        raise RuntimeError(f"Could not determine return line for '{entry_func}'.")
    frame = gdb.selected_frame()
    if frame.find_sal().line == return_line:
        # A source breakpoint on the line we already occupy can run past the
        # entire function (notably a one-line main). Stop before its return.
        block = gdb.block_for_pc(int(gdb.parse_and_eval(f"&{entry_func}")))
        instructions = frame.architecture().disassemble(block.start, block.end)
        returns = []
        for instruction in instructions:
            assembly = instruction["asm"].strip()
            if re.match(r"^(?:ret\w*\b|bx\s+lr\b)", assembly):
                returns.append(instruction["addr"])
        if frame.pc() in returns:
            return True
        if not returns:
            raise RuntimeError(f"Could not locate a return instruction for '{entry_func}'.")
        breakpoints = [gdb.Breakpoint(f"*{address:#x}") for address in returns]
        try:
            gdb.execute("continue")
            return any(breakpoint.hit_count for breakpoint in breakpoints)
        finally:
            for breakpoint in breakpoints:
                breakpoint.delete()
    breakpoint = gdb.Breakpoint(str(return_line))
    try:
        gdb.execute("continue")
        return breakpoint.hit_count > 0
    finally:
        breakpoint.delete()


def print_value(name, expression):
    gdb.execute(f'printf "{name} = "')
    try:
        gdb.execute(f"output {expression}")
    except gdb.error as e:
        print(f"<error: {e}>")
    gdb.execute('printf "\\n"')


def dump_requested_variables(vars_to_check):
    gdb.execute('printf "@@GLOBALS@@\\n"')
    for var_name in vars_to_check:
        print_value(var_name, var_name)

    var_lengths_str = os.environ.get("VAR_LENGTHS", "")
    if var_lengths_str:
        # A second LOCALS marker lets array contents replace raw pointer values.
        gdb.execute('printf "@@LOCALS@@\\n"')
        for pair in var_lengths_str.split(","):
            if ":" in pair:
                var_name, var_len = pair.split(":", 1)
                var_name, var_len = var_name.strip(), var_len.strip()
                # *ptr@len prints the pointer as an array of that length
                print_value(var_name, f"*{var_name}@{var_len}")


def redirect_inferior_output(out_file):
    """Send the inferior's stdout to ``out_file``, keeping its --args arguments.

    The stderr goes to INFERIOR_ERR when set, so GDB's own messages are not
    mixed with the program's.
    """
    arguments = gdb.parameter("args") or ""
    redirection = f"> {out_file}"
    err_file = os.environ.get("INFERIOR_ERR")
    if err_file:
        redirection += f" 2> {err_file}"
    gdb.execute(f"set args {arguments} {redirection}")


def start_at_function(target_func):
    gdb.execute("start")
    gdb.execute("delete")
    if gdb.newest_frame().name() != target_func:
        bp = gdb.Breakpoint(target_func)
        gdb.execute("continue")
        bp.delete()


def continue_and_dump_state():
    entry_func = os.environ.get("ENTRY_FUNC", "main")
    vars_to_check_str = os.environ.get("VARS_TO_CHECK", "")
    vars_to_check = [v.strip() for v in vars_to_check_str.split(",") if v.strip()]

    reached_return = False
    try:
        reached_return = continue_to_function_return(entry_func)
    except gdb.error as e:
        # The injector recognizes this prefix as a crash.
        print(f"Program received signal: {e}")

    try:
        gdb.execute('printf "@@ARGS@@\\n"')
        gdb.execute("info args")

        gdb.execute('printf "@@LOCALS@@\\n"')
        gdb.execute("info locals")

        dump_requested_variables(vars_to_check)

        gdb.execute('printf "@@REGISTERS@@\\n"')
        try:
            gdb.execute("info registers")
        finally:
            gdb.execute('printf "@@END_REGISTERS@@\\n"')
    except gdb.error:
        pass

    if reached_return:
        gdb.execute("continue")


def get_arch_config():
    try:
        arch_name = gdb.selected_frame().architecture().name().lower()
    except gdb.error:
        arch_name = "x86-64"

    if "x86-64" in arch_name:
        return {
            "arg1_reg": "rdi",
            "arg3_reg": "rdx",
            "pointer_blacklist": {
                "rsp", "esp", "sp", "spl",
                "rbp", "ebp", "bp", "bpl",
                "rdi", "edi", "di", "dil",
                "rsi", "esi", "si", "sil",
                "rip", "eip", "ip"
            },
            "safe_regs_fallback": ["eax", "edx", "ecx"]
        }
    if "aarch64" in arch_name:
        return {
            "arg1_reg": "x0",
            "arg3_reg": "x2",
            "pointer_blacklist": {"sp", "wsp", "x29", "w29", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "pc", "lr", "x30"},
            "safe_regs_fallback": ["x8", "x9", "x10"]
        }
    if "arm" in arch_name:
        return {
            "arg1_reg": "r0",
            "arg3_reg": "r2",
            "pointer_blacklist": {"sp", "r13", "fp", "r11", "r0", "r1", "r2", "r3", "pc", "r15", "lr", "r14"},
            "safe_regs_fallback": ["r4", "r5", "r6"]
        }
    if "riscv" in arch_name:
        return {
            "arg1_reg": "a0",
            "arg3_reg": "a2",
            "pointer_blacklist": {"sp", "s0", "fp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "pc", "ra"},
            "safe_regs_fallback": ["t0", "t1", "t2"]
        }
    return {
        "arg1_reg": "r0",
        "arg3_reg": "r2",
        "pointer_blacklist": {"sp", "fp"},
        "safe_regs_fallback": ["r0"],
    }
