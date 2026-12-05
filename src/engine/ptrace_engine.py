import bisect
import ctypes
import os
import re
import signal
import sys
from dataclasses import dataclass, field
import capstone as cs

from src.core.binary_loader import BinaryLoader
from src.core.models import BasicBlock, Function, Instruction

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]

PT_TRACEME = 0
PT_CONT = 7
PT_SINGLESTEP = 9
PT_GETREGS = 12
PT_SETREGS = 13
PT_SETOPTIONS = 0x4200
PTRACE_GETSIGINFO = 0x4202
PTRACE_O_EXITKILL = 0x100000


class Regs(ctypes.Structure):
    _fields_ = [
        (n, ctypes.c_ulonglong)
        for n in (
            "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax "
            "rip cs eflags rsp ss fs_base gs_base ds es fs gs".split()
        )
    ]

    def clone(self) -> "Regs":
        copy = Regs()
        ctypes.memmove(ctypes.byref(copy), ctypes.byref(self), ctypes.sizeof(Regs))
        return copy

    def to_dict(self) -> dict[str, int]:
        return {name: getattr(self, name) for name, _ in self._fields_}


class SigInfo(ctypes.Structure):
    _fields_ = [
        ("si_signo", ctypes.c_int),
        ("si_errno", ctypes.c_int),
        ("si_code", ctypes.c_int),
        ("_pad0", ctypes.c_int),
        ("si_addr", ctypes.c_ulonglong),
        ("_pad", ctypes.c_byte * (128 - 24)),
    ]


@dataclass
class MemoryRegion:
    start: int
    end: int
    perms: str
    name: str

    @property
    def is_writable(self) -> bool:
        return "w" in self.perms


@dataclass
class CrashDiagnosis:
    signal_name: str
    reason_title: str
    operation: str
    fault_address: int | None
    vma_info: str
    suspect_operands: str
    repair_hints: list[str]
    suspect_register: str | None = None


@dataclass
class StepDelta:
    regs_before: Regs
    mem_writes: list[tuple[int, bytes]]
    irreversible: bool = False


@dataclass
class StepResult:
    status: str  # "running" | "crashed" | "exited"
    static_rip: int | None
    active_function: Function | None
    active_block: BasicBlock | None
    registers: dict[str, int]
    current_insn_text: str = ""
    diagnosis: CrashDiagnosis | None = None
    writable_regions: list[str] = field(default_factory=list)
    valid_targets: list[tuple[str, int]] = field(default_factory=list)
    signal_num: int | None = None
    exit_code: int | None = None
    stepped_back: bool = False

    @property
    def active_block_id(self) -> int | None:
        return self.active_block.id if self.active_block else None


class PtraceEngine:
    def __init__(self, loader: BinaryLoader, argv: list[str] | None = None):
        if not sys.platform.startswith("linux"):
            raise RuntimeError("PtraceEngine requires Linux")

        self.loader = loader
        self.path = os.path.realpath(loader.path)
        file_type = str(getattr(loader._binary.header, "file_type", ""))
        self.is_pie = bool(getattr(loader._binary, "is_pie", False)) or ("DYN" in file_type)
        self.argv = argv or []

        self.pid: int | None = None
        self.mem_fd: int | None = None
        self.base: int = 0

        self._functions: list[Function] = loader.get_functions()
        self._func_starts: list[int] = [f.address for f in self._functions]
        self._blocks_cache: dict[int, list[BasicBlock]] = {}
        self._history: list[StepDelta] = []

        self._md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self._md.detail = True

    def _ptrace(self, request: int, addr: int | None = None, data: int | ctypes.c_void_p | None = None) -> int:
        ctypes.set_errno(0)
        res = libc.ptrace(request, self.pid, addr, data)
        if res == -1:
            err = ctypes.get_errno()
            raise OSError(err, f"ptrace(req={request}, pid={self.pid}) failed: {os.strerror(err)}")
        return res

    def start(self) -> None:
        sys.stdout.flush()
        pid = os.fork()
        if pid == 0:
            libc.ptrace(PT_TRACEME, 0, None, None)
            try:
                libc.personality(0x0040000)
            except Exception:
                pass
            os.execv(self.path, [self.path] + self.argv)
            os._exit(127)

        self.pid = pid
        _, st = os.waitpid(pid, 0)
        if not os.WIFSTOPPED(st):
            raise RuntimeError("Child process failed to start")

        self._ptrace(PT_SETOPTIONS, None, PTRACE_O_EXITKILL)
        self.mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDWR)
        self.base = self._detect_pie_base() if self.is_pie else 0
        self._history.clear()

    def jump_to_function(self, func: Function) -> StepResult:
        self._get_function_blocks(func)
        target_va = self.base + func.address
        orig_byte = self.read_raw(target_va, 1)
        if not orig_byte:
            raise RuntimeError(f"Cannot read entry byte at 0x{target_va:x}")
        self.write_raw(target_va, b"\xcc")

        sig = 0
        while True:
            self._ptrace(PT_CONT, None, sig)
            sig = 0
            _, st = os.waitpid(self.pid, 0)

            if os.WIFEXITED(st):
                return StepResult("exited", None, None, None, {}, exit_code=os.WEXITSTATUS(st))
            if os.WIFSIGNALED(st):
                return StepResult("crashed", None, None, None, {}, signal_num=os.WTERMSIG(st))

            stop_sig = os.WSTOPSIG(st)
            if stop_sig != signal.SIGTRAP:
                sig = stop_sig
                continue

            regs = self._get_regs()
            if regs.rip - 1 == target_va:
                self.write_raw(target_va, orig_byte)
                regs.rip = target_va
                self._set_regs(regs)
                self._history.clear()
                return self._build_step_result("running", regs)

    def next_step(self) -> StepResult:
        regs_before = self._get_regs()
        delta = self._record_step_delta(regs_before)

        self._ptrace(PT_SINGLESTEP, None, None)
        _, st = os.waitpid(self.pid, 0)

        if os.WIFEXITED(st):
            return StepResult("exited", None, None, None, {}, exit_code=os.WEXITSTATUS(st))
        if os.WIFSIGNALED(st):
            return StepResult("crashed", None, None, None, {}, signal_num=os.WTERMSIG(st))

        stop_sig = os.WSTOPSIG(st)
        regs_after = self._get_regs()

        if stop_sig != signal.SIGTRAP:
            regions = self.get_memory_regions()
            diag = self._diagnose_crash(regs_after, stop_sig, regions)
            return self._build_step_result(
                "crashed",
                regs_after,
                diagnosis=diag,
                signal_num=stop_sig,
                regions=regions,
            )

        self._history.append(delta)
        return self._build_step_result("running", regs_after)

    def step_back(self) -> StepResult:
        if not self._history:
            return self._build_step_result("running", self._get_regs(), stepped_back=False)

        delta = self._history[-1]
        if delta.irreversible:
            raise RuntimeError("Nie można cofnąć instrukcji systemowej (syscall)")

        self._history.pop()
        for va, old_bytes in reversed(delta.mem_writes):
            self.write_raw(va, old_bytes)

        self._set_regs(delta.regs_before)
        return self._build_step_result("running", delta.regs_before, stepped_back=True)

    def get_current_state(self) -> StepResult:
        return self._build_step_result("running", self._get_regs())

    def get_registers(self) -> dict[str, int]:
        return self._get_regs().to_dict()

    def patch_instruction(self, target: Instruction | int, new_bytes: bytes) -> None:
        static_addr = target.address if isinstance(target, Instruction) else target
        self.write_raw(self.base + static_addr, new_bytes)

    def set_register(self, name: str, value: int | str) -> int:
        clean_name = name.strip().lower()
        regs = self._get_regs()
        if not hasattr(regs, clean_name):
            raise ValueError(f"Nieznany rejestr: {name}")

        if isinstance(value, str):
            resolved = self._eval_expr(value, regs.to_dict())
        else:
            resolved = int(value) & 0xFFFFFFFFFFFFFFFF

        setattr(regs, clean_name, resolved)
        self._set_regs(regs)
        return resolved

    @staticmethod
    def _eval_expr(expr: str, reg_map: dict[str, int]) -> int:
        clean = expr.strip().lower().replace(" ", "")
        m = re.match(r"^([a-z0-9]+)([+-](0x[0-9a-f]+|\d+))?$", clean)
        if m and m.group(1) in reg_map:
            base_val = reg_map[m.group(1)]
            offset = int(m.group(2), 0) if m.group(2) else 0
            return (base_val + offset) & 0xFFFFFFFFFFFFFFFF
        return int(clean, 0) & 0xFFFFFFFFFFFFFFFF

    def kill(self) -> None:
        if self.mem_fd is not None:
            try:
                os.close(self.mem_fd)
            except Exception:
                pass
            self.mem_fd = None
        if self.pid is not None:
            try:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, os.WNOHANG)
            except Exception:
                pass
            self.pid = None

    def get_memory_regions(self) -> list[MemoryRegion]:
        if self.pid is None:
            return []
        regions: list[MemoryRegion] = []
        try:
            with open(f"/proc/{self.pid}/maps") as f:
                for line in f:
                    parts = line.split(None, 5)
                    addr_range = parts[0].split("-")
                    start = int(addr_range[0], 16)
                    end = int(addr_range[1], 16)
                    perms = parts[1]
                    raw_name = parts[5].strip() if len(parts) == 6 else "[anon]"
                    short_name = os.path.basename(raw_name) if raw_name.startswith("/") else raw_name
                    regions.append(MemoryRegion(start=start, end=end, perms=perms, name=short_name))
        except Exception:
            pass
        return regions

    def _find_valid_write_targets(self, regs: Regs, regions: list[MemoryRegion]) -> list[tuple[str, int]]:
        writable = [r for r in regions if r.is_writable]
        targets: list[tuple[str, int]] = []

        stack_candidate = (regs.rsp - 0x10) & 0xFFFFFFFFFFFFFFFF
        if any(r.start <= stack_candidate < r.end - 8 for r in writable):
            targets.append(("stos rsp-0x10 ([stack] rw-)", stack_candidate))

        try:
            for sym in getattr(self.loader._binary, "symbols", []):
                name = getattr(sym, "name", "")
                val = getattr(sym, "value", 0)
                if not name or val <= 0 or name.startswith(("_", ".")):
                    continue
                va = self.base + val
                if any(r.start <= va < r.end - 8 for r in writable):
                    targets.append((f"{name} (.data rw-)", va))
                    break
        except Exception:
            pass

        bin_name = os.path.basename(self.path)
        for r in writable:
            if r.name == bin_name and (r.end - r.start) >= 16:
                targets.append((f"{bin_name} .data (rw-)", r.start))
                break

        return targets

    def _get_siginfo(self) -> SigInfo | None:
        si = SigInfo()
        try:
            self._ptrace(PTRACE_GETSIGINFO, None, ctypes.byref(si))
            return si
        except Exception:
            return None

    def _diagnose_crash(
        self, regs: Regs, stop_sig: int, regions: list[MemoryRegion]
    ) -> CrashDiagnosis:
        reg_map = regs.to_dict()
        si = self._get_siginfo()
        si_code = si.si_code if si else 0
        si_addr = si.si_addr if si else None

        try:
            sig_label = f"{signal.Signals(stop_sig).name} ({stop_sig})"
        except ValueError:
            sig_label = f"SIGNAL ({stop_sig})"

        insn = None
        try:
            code = self.read_raw(regs.rip, 15)
            insn = next(self._md.disasm(code, regs.rip, count=1))
        except Exception:
            pass

        # 1. SIGSEGV — błędy mapowania lub uprawnień stron pamięci
        if stop_sig == signal.SIGSEGV:
            if si_code == 1:
                reason = "SEGV_MAPERR — pamięć pod adresem docelowym nie istnieje (UNMAPPED)"
            elif si_code == 2:
                reason = "SEGV_ACCERR — strona istnieje, ale brak uprawnień (np. zapis do [r--p])"
            else:
                reason = f"SIGSEGV (si_code={si_code}) — naruszenie ochrony pamięci"

            if si_addr is not None and si_addr == regs.rip:
                vma = self._describe_va(si_addr, regions)
                return CrashDiagnosis(
                    signal_name=sig_label,
                    reason_title=reason,
                    operation="WYKONANIE KODU (skok/call pod zły adres RIP)",
                    fault_address=si_addr,
                    vma_info=vma,
                    suspect_operands=f"RIP = 0x{regs.rip:x}",
                    repair_hints=[
                        "1. Kliknij '◀ Cofnij', aby wrócić przed błędny skok lub wywołanie call.",
                        "2. Zmień wartość rejestru celu skoku albo zastąp instrukcję przez 'nop' w inspektorze.",
                    ],
                )

            op_desc = "DOSTĘP DO PAMIĘCI"
            suspect_str = "Brak danych o operandzie"
            suspect_reg = None
            eff_addr = si_addr

            if insn is not None:
                for op in insn.operands:
                    if op.type == cs.CS_OP_MEM:
                        is_write = bool(op.access & cs.CS_AC_WRITE)
                        op_desc = f"{'ZAPIS' if is_write else 'ODCZYT'} ({op.size} B)"
                        calc_addr = self._calc_mem_operand_addr(insn, op, reg_map)
                        if eff_addr is None:
                            eff_addr = calc_addr

                        parts = []
                        if op.mem.base != 0:
                            bname = insn.reg_name(op.mem.base)
                            suspect_reg = bname
                            parts.append(f"{bname.upper()}=0x{reg_map.get(bname, 0):x}")
                        if op.mem.index != 0:
                            iname = insn.reg_name(op.mem.index)
                            parts.append(f"{iname.upper()}=0x{reg_map.get(iname, 0):x}")
                        suspect_str = f"Operand: {insn.op_str}  ({', '.join(parts)})"
                        break

            vma = self._describe_va(eff_addr, regions)
            hints = [
                "1. Jeśli rejestr wskaźnika ma zły adres: ustaw go na wolny obszar [rw-p] z mapy poniżej i kliknij WZNÓW.",
                "2. Jeśli instrukcja jest niepotrzebna: kliknij '◀ Cofnij', wpisz 'nop' w inspektorze -> Save -> WZNÓW.",
            ]
            return CrashDiagnosis(
                signal_name=sig_label,
                reason_title=reason,
                operation=op_desc,
                fault_address=eff_addr,
                vma_info=vma,
                suspect_operands=suspect_str,
                repair_hints=hints,
                suspect_register=suspect_reg,
            )

        # 2. SIGFPE — dzielenie przez zero / przepełnienie arytmetyczne
        if stop_sig == signal.SIGFPE:
            reason = (
                "FPE_INTDIV — dzielenie całkowite przez zero"
                if si_code == 1
                else f"SIGFPE (si_code={si_code}) — wyjątek jednostki arytmetycznej CPU"
            )
            suspect_str = insn.op_str if insn else "-"
            suspect_reg = None
            if insn is not None and insn.operands:
                op = insn.operands[0]
                if op.type == cs.CS_OP_REG:
                    rname = insn.reg_name(op.reg)
                    suspect_reg = rname
                    suspect_str = f"Dzielnik: {rname.upper()} = 0x{reg_map.get(rname, 0):x} (ZERO)"
            return CrashDiagnosis(
                signal_name=sig_label,
                reason_title=reason,
                operation="ARYTMETYKA CPU (div / idiv)",
                fault_address=regs.rip,
                vma_info=self._describe_va(regs.rip, regions),
                suspect_operands=suspect_str,
                repair_hints=[
                    "1. Ustaw niezerową wartość w rejestrze dzielnika (np. ecx=1) i kliknij WZNÓW.",
                    "2. Albo kliknij '◀ Cofnij' i nadpisz rozkaz dzielenia instrukcjami NOP.",
                ],
                suspect_register=suspect_reg,
            )

        # 3. SIGILL — nielegalna lub uszkodzona instrukcja
        if stop_sig == signal.SIGILL:
            return CrashDiagnosis(
                signal_name=sig_label,
                reason_title="ILL_ILLOPC — nielegalny kod rozkazu lub celowa pułapka (np. ud2)",
                operation="DEKODOWANIE INSTRUKCJI CPU",
                fault_address=regs.rip,
                vma_info=self._describe_va(regs.rip, regions),
                suspect_operands=self._disasm_at(regs.rip),
                repair_hints=[
                    "1. Wpisz 'nop' w inspektorze bloku (lub hex: 90 90 pod adresem RIP) -> Save -> WZNÓW.",
                    "2. Jeśli proces wpadł tu przez błędny skok: kliknij '◀ Cofnij' i popraw skok.",
                ],
            )

        # 4. Pozostałe sygnały (SIGBUS, SIGABRT itd.)
        return CrashDiagnosis(
            signal_name=sig_label,
            reason_title=f"Sygnał {sig_label} (si_code={si_code})",
            operation="WYKONANIE PROGRAMU",
            fault_address=si_addr if si_addr is not None else regs.rip,
            vma_info=self._describe_va(si_addr if si_addr is not None else regs.rip, regions),
            suspect_operands=self._disasm_at(regs.rip),
            repair_hints=[
                "1. Kliknij '◀ Cofnij', sprawdź rejestry i mapę pamięci poniżej.",
                "2. Zmodyfikuj rejestr albo załataj blok instrukcjami NOP w inspektorze.",
            ],
        )

    @staticmethod
    def _describe_va(va: int | None, regions: list[MemoryRegion]) -> str:
        if va is None:
            return "Nieznany adres wirtualny"
        for r in regions:
            if r.start <= va < r.end:
                return f"0x{va:x} -> segment '{r.name}' [{r.perms}] (0x{r.start:x}-0x{r.end:x})"
        return f"0x{va:x} -> UNMAPPED (brak strony w /proc/pid/maps)"

    def _disasm_at(self, va: int) -> str:
        try:
            code = self.read_raw(va, 15)
            insn = next(self._md.disasm(code, va - self.base, count=1))
            return f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip()
        except Exception:
            return f"0x{va - self.base:x}: <unknown>"

    def _get_function_blocks(self, func: Function) -> list[BasicBlock]:
        if func.address not in self._blocks_cache:
            blocks = self.loader.get_blocks(func)
            self._blocks_cache[func.address] = sorted(blocks, key=lambda b: b.start_address)
        return self._blocks_cache[func.address]

    def _resolve_location(self, static_rip: int) -> tuple[Function | None, BasicBlock | None]:
        if not self._functions:
            return None, None

        f_idx = bisect.bisect_right(self._func_starts, static_rip) - 1
        if f_idx < 0:
            return None, None

        func = self._functions[f_idx]
        if not (func.address <= static_rip < func.address + func.size):
            return None, None

        blocks = self._get_function_blocks(func)
        if not blocks:
            return func, None

        b_starts = [b.start_address for b in blocks]
        b_idx = bisect.bisect_right(b_starts, static_rip) - 1
        if b_idx >= 0:
            blk = blocks[b_idx]
            if blk.start_address <= static_rip < blk.end_address:
                return func, blk

        return func, None

    def _build_step_result(
        self,
        status: str,
        regs: Regs,
        diagnosis: CrashDiagnosis | None = None,
        signal_num: int | None = None,
        stepped_back: bool = False,
        regions: list[MemoryRegion] | None = None,
    ) -> StepResult:
        static_rip = regs.rip - self.base
        func, blk = self._resolve_location(static_rip)
        reg_list = regions if regions is not None else self.get_memory_regions()
        writable_lines = [
            f"0x{r.start:012x}-0x{r.end:012x} [{r.perms}] {r.name}"
            for r in reg_list
            if r.is_writable
        ]
        valid_targets = self._find_valid_write_targets(regs, reg_list)

        return StepResult(
            status=status,
            static_rip=static_rip,
            active_function=func,
            active_block=blk,
            registers=regs.to_dict(),
            current_insn_text=self._disasm_at(regs.rip),
            diagnosis=diagnosis,
            writable_regions=writable_lines,
            valid_targets=valid_targets,
            signal_num=signal_num,
            stepped_back=stepped_back,
        )

    def _record_step_delta(self, regs: Regs) -> StepDelta:
        code = self.read_raw(regs.rip, 15)
        if not code:
            return StepDelta(regs_before=regs.clone(), mem_writes=[])

        insns = list(self._md.disasm(code, regs.rip, count=1))
        if not insns:
            return StepDelta(regs_before=regs.clone(), mem_writes=[])

        insn = insns[0]
        if insn.mnemonic == "syscall":
            return StepDelta(regs_before=regs.clone(), mem_writes=[], irreversible=True)

        writes: list[tuple[int, bytes]] = []
        reg_map = regs.to_dict()

        if insn.group(cs.CS_GRP_CALL) or insn.mnemonic.startswith("push"):
            target_rsp = regs.rsp - 8
            old_stack = self.read_raw(target_rsp, 8)
            if old_stack:
                writes.append((target_rsp, old_stack))
        else:
            for op in insn.operands:
                if op.type == cs.CS_OP_MEM and (op.access & cs.CS_AC_WRITE):
                    addr = self._calc_mem_operand_addr(insn, op, reg_map)
                    if addr is not None:
                        old_mem = self.read_raw(addr, op.size)
                        if old_mem:
                            writes.append((addr, old_mem))

        return StepDelta(regs_before=regs.clone(), mem_writes=writes)

    def _calc_mem_operand_addr(
        self, insn: cs.CsInsn, op: cs.x86.X86Op, reg_map: dict[str, int]
    ) -> int | None:
        base_val = 0
        if op.mem.base != 0:
            base_name = insn.reg_name(op.mem.base)
            if base_name == "rip":
                base_val = insn.address + insn.size
            else:
                base_val = reg_map.get(base_name, 0)

        index_val = 0
        if op.mem.index != 0:
            index_name = insn.reg_name(op.mem.index)
            index_val = reg_map.get(index_name, 0) * op.mem.scale

        return (base_val + index_val + op.mem.disp) & 0xFFFFFFFFFFFFFFFF

    def _detect_pie_base(self) -> int:
        starts = []
        with open(f"/proc/{self.pid}/maps") as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) == 6 and os.path.realpath(parts[5].strip()) == self.path:
                    starts.append(int(parts[0].split("-")[0], 16))
        return min(starts) if starts else 0

    def read_raw(self, va: int, size: int) -> bytes:
        if size <= 0 or self.mem_fd is None:
            return b""
        try:
            return os.pread(self.mem_fd, size, va)
        except OSError:
            if size > 1:
                bytes_to_page_end = 0x1000 - (va & 0xFFF)
                if 0 < bytes_to_page_end < size:
                    try:
                        return os.pread(self.mem_fd, bytes_to_page_end, va)
                    except OSError:
                        return b""
            return b""

    def write_raw(self, va: int, data: bytes) -> None:
        if self.mem_fd is not None:
            os.pwrite(self.mem_fd, data, va)

    def _get_regs(self) -> Regs:
        r = Regs()
        self._ptrace(PT_GETREGS, None, ctypes.byref(r))
        return r

    def _set_regs(self, r: Regs) -> None:
        self._ptrace(PT_SETREGS, None, ctypes.byref(r))