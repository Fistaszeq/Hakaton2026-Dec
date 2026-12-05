from pathlib import Path
import lief
import capstone as cs
from .models import Function, BasicBlock, Instruction, MemorySegment

class BinaryLoader:
    def __init__(self, binary_path: str | Path):
        self.path = Path(binary_path)
        self._binary = lief.parse(str(self.path))
        if self._binary is None:
            raise ValueError(f"File Not Found: {self.path}")

        self._md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self._md.detail = True

    @property
    def entrypoint(self) -> int:
        return self._binary.entrypoint

    def get_segments(self) -> list[MemorySegment]:
        segments = []
        for seg in self._binary.segments:
            if int(seg.type) == 1 and seg.virtual_size > 0:
                raw = bytes(seg.content)
                padded = raw.ljust(seg.virtual_size, b"\x00")
                segments.append(MemorySegment(
                    vaddr=seg.virtual_address,
                    size=seg.virtual_size,
                    data=padded,
                    flags=int(seg.flags),
                ))
        return segments

    def get_functions(self) -> list[Function]:
        result = []
        for f in self._binary.functions:
            if f.address > 0 and f.size > 0:
                result.append(Function(
                    name=f.name or f"sub_{f.address:x}",
                    address=f.address,
                    size=f.size,
                ))
        return sorted(result, key=lambda fn: fn.address)

    def get_blocks(self, func: Function) -> list[BasicBlock]:
        code = bytes(self._binary.get_content_from_virtual_address(func.address, func.size))
        raw_insns = list(self._md.disasm(code, func.address))
        if not raw_insns:
            return []

        func_end = func.address + func.size
        leaders = self._find_leaders(raw_insns, func.address, func_end)
        return self._split_blocks(raw_insns, code, func.address, leaders)

    def _find_leaders(
        self, insns: list[cs.CsInsn], func_start: int, func_end: int
    ) -> list[int]:
        leaders = {func_start}

        for idx, insn in enumerate(insns):
            is_jump = insn.group(cs.CS_GRP_JUMP)
            is_ret = insn.group(cs.CS_GRP_RET)

            if is_jump or is_ret:
                if idx + 1 < len(insns):
                    leaders.add(insns[idx + 1].address)
                if is_jump and insn.operands and insn.operands[0].type == cs.CS_OP_IMM:
                    target = insn.operands[0].imm
                    if func_start <= target < func_end:
                        leaders.add(target)

        return sorted(leaders)

    def _split_blocks(
        self,
        insns: list[cs.CsInsn],
        func_code: bytes,
        func_start: int,
        leaders: list[int],
    ) -> list[BasicBlock]:
        blocks: list[BasicBlock] = []
        leader_set = set(leaders)
        current_insns: list[Instruction] = []

        for insn in insns:
            if insn.address in leader_set and current_insns:
                blocks.append(self._pack_block(current_insns, func_code, func_start))
                current_insns = []

            current_insns.append(Instruction(
                address=insn.address,
                size=insn.size,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                raw_bytes=bytes(insn.bytes),
            ))

        if current_insns:
            blocks.append(self._pack_block(current_insns, func_code, func_start))

        return blocks

    def _pack_block(
        self, insns: list[Instruction], func_code: bytes, func_start: int
    ) -> BasicBlock:
        start = insns[0].address
        end = insns[-1].address + insns[-1].size
        offset = start - func_start
        size = end - start

        return BasicBlock(
            id=start,
            start_address=start,
            end_address=end,
            raw_bytes=func_code[offset : offset + size],
            instructions=insns,
        )