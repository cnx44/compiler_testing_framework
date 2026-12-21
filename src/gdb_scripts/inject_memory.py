import gdb
import random
import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from gdb_utils import continue_and_dump_state, start_at_function, redirect_inferior_output

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set verbose off")


def resolve_memory_target(payload_ptr, length_var, inferior):
    print(f"[DIAG] Evaluating base pointer: {payload_ptr}")
    value = gdb.parse_and_eval(payload_ptr)
    value_type = value.type.strip_typedefs()
    is_pointer = value_type.code == gdb.TYPE_CODE_PTR
    is_array = value_type.code == gdb.TYPE_CODE_ARRAY
    address = value if is_pointer else value.address
    if address is None:
        raise ValueError(f"'{payload_ptr}' has no memory address.")
    base_addr = int(address)
    if base_addr <= 0:
        raise ValueError(f"'{payload_ptr}' has an invalid memory address: {hex(base_addr)}.")
    print(f"[DIAG] Base address found: {hex(base_addr)}")

    element_type = value_type.target() if is_pointer or is_array else value_type
    element_size = int(element_type.sizeof)
    if element_size <= 0:
        raise ValueError(f"'{payload_ptr}' has a nonpositive element size: {element_size}.")

    known_elements = None
    if is_array:
        known_elements = int(value_type.sizeof) // element_size
    elif not is_pointer:
        known_elements = 1

    if length_var:
        print(f"[DIAG] Evaluating length variable: {length_var}")
        max_elements = int(gdb.parse_and_eval(length_var))
        if max_elements > 1_000_000:
            raise ValueError(f"'{length_var}' exceeds the maximum length of 1000000 elements.")
    elif is_array:
        max_elements = known_elements
        print(f"[DIAG] Inferred static array length: {max_elements} elements")
    else:
        max_elements = 1
        print("[DIAG] No length_var provided and not a static array. Defaulting to 1 element.")

    if max_elements <= 0:
        raise ValueError(f"'{payload_ptr}' has a nonpositive length: {max_elements}.")
    if known_elements is not None and max_elements > known_elements:
        raise ValueError(f"'{payload_ptr}' has {known_elements} elements, but {max_elements} were requested.")
    print(f"[DIAG] Payload length: {max_elements} elements")

    payload_byte_size = max_elements * element_size
    print(f"[DIAG] Total payload size: {payload_byte_size} bytes")
    address_limit = 1 << (8 * int(address.type.sizeof))
    if base_addr + payload_byte_size > address_limit:
        raise ValueError(f"'{payload_ptr}' extends past the target address space.")

    inferior.read_memory(base_addr, 1)
    offset = random.randrange(payload_byte_size)
    target_address = base_addr + offset
    print(f"[DIAG] Successfully calculated target: {hex(target_address)}")
    return target_address, f"Config Bounds ({payload_ptr} + {offset})"


def inject_diagnostic_memory():
    target_func = os.environ.get("TARGET_FUNC")
    max_steps_env = os.environ.get("MAX_STEPS")
    data_only_mode = os.environ.get("DATA_ONLY_MODE", "0")
    payload_ptr = os.environ.get("PAYLOAD_PTR", "")
    length_var = os.environ.get("LENGTH_VAR", "")

    if not target_func or not max_steps_env:
        raise RuntimeError("Missing TARGET_FUNC or MAX_STEPS.")
    if length_var and not payload_ptr:
        raise ValueError("LENGTH_VAR requires PAYLOAD_PTR.")

    max_steps = int(max_steps_env)
    out_file = os.environ.get("INFERIOR_OUT", ".inferior_out.txt")
    redirect_inferior_output(out_file)
    start_at_function(target_func)

    print(f"\n--- Diagnostic Injection Start (Data Mode: {data_only_mode}) ---")
    steps = random.randint(1, max_steps)
    print(f"[DIAG] Stepping forward {steps} instructions...")
    gdb.execute(f"nexti {steps}", to_string=True)

    inferior = gdb.selected_inferior()
    if payload_ptr:
        if gdb.newest_frame().name() != target_func:
            raise ValueError(f"Execution left '{target_func}' before resolving '{payload_ptr}'.")
        target_address, strategy_used = resolve_memory_target(payload_ptr, length_var, inferior)
    else:
        try:
            rsp_val = int(gdb.parse_and_eval("(unsigned long long)$sp"))
            rbp_val = int(gdb.parse_and_eval("(unsigned long long)$fp"))
            print(f"[DIAG] Fallback triggered. Stack bounds: SP={hex(rsp_val)}, FP={hex(rbp_val)}")

            if rbp_val > rsp_val + 8:
                target_address = rsp_val + random.randrange(rbp_val - rsp_val)
                strategy_used = "Safe Stack Bounds"
            else:
                target_address = rsp_val + random.randrange(4)
                strategy_used = "RSP Direct"
        except Exception as e:
            raise RuntimeError(f"No stack address to inject into: {e}")

    print(f"[DIAG] Final Injection Target: {hex(target_address)} (Strategy: {strategy_used})")

    # Reading a single byte never goes past the end of the payload.
    mem_bytes = bytearray(inferior.read_memory(target_address, 1))
    bit_to_flip = random.randrange(8)
    mem_bytes[0] ^= 1 << bit_to_flip
    inferior.write_memory(target_address, bytes(mem_bytes))

    print(f"[*] Injected memory at {hex(target_address)}, flipped bit {bit_to_flip}")
    
    continue_and_dump_state()

try:
    inject_diagnostic_memory()
except Exception as e:
    print(f"[FATAL] Uncaught Exception in memory injection: {e}")
finally:
    gdb.execute("quit")
