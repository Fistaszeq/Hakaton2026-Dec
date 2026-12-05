import os
import queue
import re
import struct
import sys
import threading
import time

from src.core.binary_loader import BinaryLoader
from src.core.models import BasicBlock, Function
from src.app.mapper import GraphMapper
from src.engine.ptrace_engine import PtraceEngine, StepResult
from src.gui import CFGViewerApp, FunctionGraphDTO, otworz_okno_grafu

DEFAULT_BINARY_PATH = "/home/irritator/Program/python/Hakaton2026-Dec/tests/fixtures/code1.out"
DEFAULT_DELAY_MS = 80

STDLIB_PREFIXES = ("__", "_ZSt", "_ZNSt", "_ZNKSt", "_ZThn", "_ZTv", "__gnu_cxx")
STDLIB_NAMES = {
    "_init", "_fini", "_start",
    "deregister_tm_clones", "register_tm_clones", "frame_dummy",
}

REG_ENCODING = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3,
    "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
}


def load_binary_bundle(binary_path: str):
    loader = BinaryLoader(binary_path)
    all_functions = loader.get_functions()

    user_functions = [
        f for f in all_functions
        if not f.name.startswith(STDLIB_PREFIXES) and f.name not in STDLIB_NAMES
    ] or all_functions

    symbol_map = {f.address: f.name for f in all_functions}
    mapper = GraphMapper(symbol_map=symbol_map, human_readable=True)

    funcs_by_id: dict[int, Function] = {f.address: f for f in user_functions}
    blocks_by_func_id: dict[int, dict[int, BasicBlock]] = {}
    graphs_by_func_id: dict[int, FunctionGraphDTO] = {}

    for fn in user_functions:
        fn_blocks = loader.get_blocks(fn)
        blocks_by_func_id[fn.address] = {b.id: b for b in fn_blocks}
        graphs_by_func_id[fn.address] = mapper.map_function(fn, fn_blocks)

    start_func = next((f for f in user_functions if f.name == "main"), user_functions[0])
    start_graph = graphs_by_func_id[start_func.address]
    return loader, funcs_by_id, blocks_by_func_id, graphs_by_func_id, start_func, start_graph


def encode_simple_asm(asm_line: str) -> bytes:
    clean = asm_line.strip().lower()
    if clean == "nop":
        return b"\x90"
    if clean == "ret":
        return b"\xc3"

    m = re.match(r"^mov\s+(r[a-z]{2})\s*,\s*(0x[0-9a-f]+|\d+)$", clean)
    if m and m.group(1) in REG_ENCODING:
        reg_idx = REG_ENCODING[m.group(1)]
        val = int(m.group(2), 0) & 0xFFFFFFFFFFFFFFFF
        return bytes([0x48, 0xB8 + reg_idx]) + struct.pack("<Q", val)

    m32 = re.match(r"^mov\s+(e[a-z]{2})\s*,\s*(0x[0-9a-f]+|\d+)$", clean)
    if m32:
        r64 = "r" + m32.group(1)[1:]
        if r64 in REG_ENCODING:
            reg_idx = REG_ENCODING[r64]
            val = int(m32.group(2), 0) & 0xFFFFFFFF
            return bytes([0xB8 + reg_idx]) + struct.pack("<I", val)

    try:
        import keystone as ks
        engine = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64)
        encoding, _ = engine.asm(asm_line)
        return bytes(encoding)
    except Exception as exc:
        raise ValueError(f"Nie udało się zakodować instrukcji '{asm_line}': {exc}") from exc


def build_call_patch(block: BasicBlock, target_func_addr: int) -> bytes:
    call_size = 5
    covered_size = 0
    for insn in block.instructions:
        covered_size += insn.size
        if covered_size >= call_size:
            break

    if covered_size < call_size:
        raise ValueError(f"Blok 0x{block.id:x} jest za krótki na CALL ({covered_size}B)")

    rel_offset = target_func_addr - (block.start_address + call_size)
    return b"\xe8" + struct.pack("<i", rel_offset) + (b"\x90" * (covered_size - call_size))


def main() -> None:
    initial_path = os.path.realpath(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_BINARY_PATH
    loader, funcs_by_id, blocks_by_func_id, graphs_by_func_id, start_func, start_graph = load_binary_bundle(
        initial_path
    )

    cmd_queue: queue.Queue[tuple[str, object]] = queue.Queue()
    is_running = threading.Event()
    stop_worker = threading.Event()

    state = {
        "app": None,
        "loader": loader,
        "funcs_by_id": funcs_by_id,
        "blocks_by_func_id": blocks_by_func_id,
        "graphs_by_func_id": graphs_by_func_id,
        "current_func": start_func,
        "last_block_id": None,
        "step_delay_sec": DEFAULT_DELAY_MS / 1000.0,
    }

    def sync_step_to_gui(step: StepResult, is_undo: bool = False, extra_msg: str = "") -> None:
        app: CFGViewerApp | None = state["app"]
        if app is None:
            return

        if step.status == "exited":
            is_running.clear()
            app.set_paused_state(True)
            app.update_cpu_state("PROGRAM ZAKOŃCZONY", {}, is_crash=False)
            app.set_status(f"ZAKOŃCZONO (kod wyjścia: {step.exit_code}). Kliknij Restart.")
            return

        cur_fn: Function = state["current_func"]
        in_displayed_func = (
            step.active_function is not None and step.active_function.address == cur_fn.address
        )
        new_block_id = step.active_block_id if in_displayed_func else None
        prev_block_id = state["last_block_id"]

        if step.status == "crashed":
            is_running.clear()
            app.set_paused_state(True)
            if new_block_id is not None and new_block_id != prev_block_id:
                state["last_block_id"] = new_block_id
                app.execute_block(new_block_id)
            app.update_cpu_state(
                step.current_insn_text,
                step.registers,
                is_crash=True,
                diagnosis=step.diagnosis,
                writable_regions=step.writable_regions,
                valid_targets=step.valid_targets,
            )
            diag_summary = step.diagnosis.reason_title if step.diagnosis else f"sygnał {step.signal_num}"
            app.set_status(f"CRASH: {diag_summary} — sprawdź panel diagnozy po prawej")
            return

        app.update_cpu_state(
            step.current_insn_text,
            step.registers,
            is_crash=False,
            diagnosis=None,
            writable_regions=step.writable_regions,
            valid_targets=step.valid_targets,
        )
        prefix = "DZIAŁA" if is_running.is_set() else "PAUZA"
        fn_label = step.active_function.name if step.active_function else "libc/std"
        suffix = f" | {extra_msg}" if extra_msg else ""
        app.set_status(f"[{prefix}] ({fn_label}) {step.current_insn_text}{suffix}")

        if is_undo:
            if new_block_id != prev_block_id:
                state["last_block_id"] = new_block_id
                app.undo_last_block()
            return

        entered_block = new_block_id is not None and (
            new_block_id != prev_block_id or step.static_rip == new_block_id
        )
        if entered_block:
            state["last_block_id"] = new_block_id
            app.execute_block(new_block_id)

    def engine_worker_thread() -> None:
        engine = PtraceEngine(state["loader"])

        def boot_in_worker(func: Function) -> None:
            is_running.clear()
            engine.kill()
            engine.start()
            state["current_func"] = func
            state["last_block_id"] = None
            entry_step = engine.jump_to_function(func)
            is_running.set()
            app: CFGViewerApp | None = state["app"]
            if app is not None:
                app.set_paused_state(False)
            sync_step_to_gui(entry_step)

        try:
            while not stop_worker.is_set():
                while True:
                    try:
                        cmd, payload = cmd_queue.get_nowait()
                    except queue.Empty:
                        break

                    if cmd == "quit":
                        stop_worker.set()
                        return
                    elif cmd == "load_binary":
                        new_path = str(payload)
                        is_running.clear()
                        try:
                            new_loader, new_funcs, new_blocks, new_graphs, new_start_fn, new_start_graph = (
                                load_binary_bundle(new_path)
                            )
                            engine.kill()
                            state["loader"] = new_loader
                            state["funcs_by_id"] = new_funcs
                            state["blocks_by_func_id"] = new_blocks
                            state["graphs_by_func_id"] = new_graphs
                            engine = PtraceEngine(new_loader)

                            app: CFGViewerApp | None = state["app"]
                            if app is not None:
                                app.set_available_functions(
                                    list(new_graphs.values()),
                                    active_graph=new_start_graph,
                                    binary_path=new_path,
                                )
                            boot_in_worker(new_start_fn)
                        except Exception as exc:
                            app = state["app"]
                            if app is not None:
                                app.set_paused_state(True)
                                app.set_status(f"Nie udało się załadować binarki: {exc}")
                    elif cmd == "boot":
                        boot_in_worker(payload)  # type: ignore[arg-type]
                    elif cmd == "pause_refresh":
                        if engine.pid is not None:
                            sync_step_to_gui(engine.get_current_state())
                    elif cmd == "step_back":
                        if engine.pid is not None:
                            try:
                                step = engine.step_back()
                                msg = "Cofnięto o 1 instrukcję" if step.stepped_back else "Początek historii"
                                sync_step_to_gui(step, is_undo=step.stepped_back, extra_msg=msg)
                            except Exception as exc:
                                if state["app"]:
                                    state["app"].set_status(f"Błąd cofania: {exc}")
                    elif cmd == "set_reg":
                        reg_name, expr = payload  # type: ignore[misc]
                        if engine.pid is not None:
                            try:
                                new_val = engine.set_register(reg_name, expr)
                                sync_step_to_gui(
                                    engine.get_current_state(),
                                    extra_msg=f"Ustawiono {reg_name.upper()} = 0x{new_val:x}",
                                )
                            except Exception as exc:
                                if state["app"]:
                                    state["app"].set_status(f"Błąd rejestru: {exc}")
                    elif cmd == "patch":
                        addr, patch_bytes, msg = payload  # type: ignore[misc]
                        if engine.pid is not None:
                            engine.patch_instruction(addr, patch_bytes)
                            sync_step_to_gui(engine.get_current_state(), extra_msg=msg)

                if stop_worker.is_set():
                    break

                if not is_running.is_set() or engine.pid is None:
                    time.sleep(0.02)
                    continue

                step = engine.next_step()
                sync_step_to_gui(step, is_undo=False)

                if step.status == "running" and step.active_function is not None and is_running.is_set():
                    deadline = time.monotonic() + state["step_delay_sec"]
                    while is_running.is_set() and not stop_worker.is_set():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        time.sleep(min(0.01, remaining))
        except Exception as exc:
            is_running.clear()
            app: CFGViewerApp | None = state["app"]
            if app is not None:
                app.set_paused_state(True)
                app.set_status(f"Błąd silnika: {exc}")
        finally:
            engine.kill()

    def on_gui_ready(app: CFGViewerApp) -> None:
        state["app"] = app
        worker = threading.Thread(target=engine_worker_thread, daemon=True)
        worker.start()
        cmd_queue.put(("boot", start_func))

    def on_open_binary(new_path: str) -> None:
        is_running.clear()
        cmd_queue.put(("load_binary", new_path))

    def on_timebase_changed(delay_sec: float) -> None:
        state["step_delay_sec"] = max(0.001, delay_sec)

    def on_toggle_pause(paused: bool) -> None:
        if paused:
            is_running.clear()
            cmd_queue.put(("pause_refresh", None))
        else:
            is_running.set()

    def on_step_back() -> None:
        is_running.clear()
        cmd_queue.put(("step_back", None))

    def on_restart() -> None:
        is_running.clear()
        app: CFGViewerApp | None = state["app"]
        if app is not None:
            app.reset_execution()
        cmd_queue.put(("boot", state["current_func"]))

    def on_function_selected(selected_dto: FunctionGraphDTO) -> None:
        target_fn = state["funcs_by_id"].get(selected_dto.func_id)
        if target_fn is not None:
            is_running.clear()
            cmd_queue.put(("boot", target_fn))

    def on_register_edited(reg_name: str, expr: str | int) -> None:
        is_running.clear()
        app: CFGViewerApp | None = state["app"]
        if app is not None:
            app.set_paused_state(True)
        cmd_queue.put(("set_reg", (reg_name, expr)))

    def on_block_saved(block_id: int, new_display_text: str) -> None:
        is_running.clear()
        app: CFGViewerApp | None = state["app"]
        if app is not None:
            app.set_paused_state(True)

        cur_fn: Function = state["current_func"]
        block = state["blocks_by_func_id"].get(cur_fn.address, {}).get(block_id)

        try:
            asm_match = re.search(r"asm\s*@(0x[0-9a-fA-F]+|\d+)\s*:\s*(.+)", new_display_text)
            if asm_match:
                patch_addr = int(asm_match.group(1), 0)
                patch_bytes = encode_simple_asm(asm_match.group(2))
                cmd_queue.put((
                    "patch",
                    (patch_addr, patch_bytes, f"Załatano 0x{patch_addr:x} ({patch_bytes.hex()})"),
                ))
                return

            hex_match = re.search(r"hex(?:\s*@(0x[0-9a-fA-F]+|\d+))?\s*:\s*([0-9a-fA-F\s]+)", new_display_text)
            if hex_match:
                if hex_match.group(1):
                    patch_addr = int(hex_match.group(1), 0)
                elif block is not None:
                    patch_addr = block.start_address
                else:
                    raise ValueError("Podaj adres po hex @0x...")
                patch_bytes = bytes.fromhex(hex_match.group(2))
                cmd_queue.put((
                    "patch",
                    (patch_addr, patch_bytes, f"Wpisano bajty {patch_bytes.hex()} pod 0x{patch_addr:x}"),
                ))
                return

            if block is None:
                return

            call_match = re.search(r"\[func_id:\s*(\d+)\]", new_display_text)
            if call_match:
                target_addr = int(call_match.group(1))
                patch = build_call_patch(block, target_addr)
                cmd_queue.put((
                    "patch",
                    (block.start_address, patch, f"Załatano blok 0x{block_id:x} wywołaniem 0x{target_addr:x}"),
                ))
                return

            if new_display_text.strip().lower() == "nop":
                patch = b"\x90" * len(block.raw_bytes)
                cmd_queue.put((
                    "patch",
                    (block.start_address, patch, f"Wyzerowano blok 0x{block_id:x} instrukcjami NOP"),
                ))
        except Exception as exc:
            if app is not None:
                app.set_status(f"Błąd patchowania: {exc}")

    try:
        otworz_okno_grafu(
            func_graph=start_graph,
            available_functions=list(graphs_by_func_id.values()),
            initial_binary_path=initial_path,
            initial_delay_ms=DEFAULT_DELAY_MS,
            on_ready=on_gui_ready,
            on_open_binary=on_open_binary,
            on_timebase_changed=on_timebase_changed,
            on_toggle_pause=on_toggle_pause,
            on_step_back=on_step_back,
            on_restart=on_restart,
            on_function_selected=on_function_selected,
            on_block_saved=on_block_saved,
            on_register_edited=on_register_edited,
        )
    finally:
        stop_worker.set()
        is_running.clear()
        cmd_queue.put(("quit", None))
        time.sleep(0.05)
        os._exit(0)


if __name__ == "__main__":
    main()