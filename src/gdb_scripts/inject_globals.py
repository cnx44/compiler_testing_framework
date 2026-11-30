import gdb
import random
import os
import sys
import re

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from gdb_utils import continue_and_dump_state, start_at_function, redirect_inferior_output

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set verbose off")

def get_all_globals():
    target_src = os.environ.get("TARGET_SRC", "")
    output = gdb.execute("info variables", to_string=True)
    candidates = []
    in_source_files = False
    in_target_file = True if not target_src else False
    
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
            
        if line.startswith("All defined variables:"):
            in_source_files = True
            continue
            
        if line.startswith("Non-debugging symbols:"):
            in_source_files = False
            continue
            
        if in_source_files:
            if line.startswith("File "):
                # e.g. "File /path/main.c:". The name must match exactly, or
                # "main.c" would also select the globals of "domain.c".
                path = line[len("File "):].rstrip(":")
                in_target_file = not target_src or os.path.basename(path) == target_src
                continue
            
            if not in_target_file:
                continue
                
            # GDB prints declarations such as "static float my_static[10];".
            match = re.search(r'\b([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[.*\])?\s*;', line)
            if match:
                candidates.append(match.group(1))
                
    return candidates

def inject_global():
    target_func = os.environ.get("TARGET_FUNC")
    max_steps_env = os.environ.get("MAX_STEPS")
    target_global = os.environ.get("TARGET_GLOBAL", "").strip()

    if not target_func or not max_steps_env:
        raise RuntimeError("Missing TARGET_FUNC or MAX_STEPS.")

    max_steps = int(max_steps_env)
    
    out_file = os.environ.get("INFERIOR_OUT", ".inferior_out.txt")
    redirect_inferior_output(out_file)
    # Extract candidates before start to avoid slow info variables!
    candidates = []
    if not target_global:
        candidates = get_all_globals()
        if not candidates:
            raise RuntimeError("No global variables found to inject.")

    start_at_function(target_func)

    steps = random.randint(1, max_steps)
    print(f"[DIAG] Stepping forward {steps} instructions...")
    gdb.execute(f"nexti {steps}", to_string=True)

    inferior = gdb.selected_inferior()
    
    target_addr = None
    data_type_size = 4
    strategy_used = ""
    var_name = target_global

    if target_global:
        strategy_used = f"Explicit Target ({target_global})"
    else:
        var_name = random.choice(candidates)
        strategy_used = f"Random Global ({var_name})"
        
    try:
        val = gdb.parse_and_eval(var_name)
        target_addr = int(val.address)
        data_type_size = int(val.type.sizeof)
    except Exception as e:
        raise RuntimeError(f"Failed to evaluate target '{var_name}': {e}")

    if not target_addr:
        raise RuntimeError(f"Invalid address for target '{var_name}'.")

    print(f"[DIAG] Final Injection Target: {hex(target_addr)} (Size: {data_type_size} bytes, Strategy: {strategy_used})")

    # Limit to injecting in the first 8 bytes if the variable is huge (like a large array)
    inject_size = min(data_type_size, 8)
    
    mem_view = inferior.read_memory(target_addr, inject_size)
    mem_bytes = bytearray(mem_view)

    bit_to_flip = random.randint(0, (inject_size * 8) - 1)
    byte_index = bit_to_flip // 8
    bit_index = bit_to_flip % 8

    mem_bytes[byte_index] ^= (1 << bit_index)
    inferior.write_memory(target_addr, bytes(mem_bytes))

    print(f"[*] Injected global variable successfully. Flipped bit {bit_to_flip}")
    
    continue_and_dump_state()

try:
    inject_global()
except Exception as e:
    print(f"[FATAL] Uncaught Exception in global injection: {e}")
finally:
    gdb.execute("quit")
