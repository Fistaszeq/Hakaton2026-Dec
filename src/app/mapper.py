from src.core.models import BasicBlock, Function, Instruction
from src.gui.models import FunctionGraphDTO, GraphBlockDTO, GraphEdgeDTO

UNCONDITIONAL_JUMPS = {"jmp"}
RETURN_INSNS = {"ret", "retn", "retf", "hlt", "ud2", "int3"}
CONDITIONAL_JUMPS = {
    "je", "jz", "jne", "jnz",
    "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng",
    "ja", "jnbe", "jae", "jnb", "jb", "jnae", "jbe", "jna",
    "js", "jns", "jo", "jno", "jp", "jpe", "jnp", "jpo",
    "jcxz", "jecxz", "jrcxz",
}

CMP_CONDITIONS = {
    "je": "==", "jz": "==",
    "jne": "!=", "jnz": "!=",
    "jg": ">", "ja": ">",
    "jge": ">=", "jae": ">=",
    "jl": "<", "jb": "<",
    "jle": "<=", "jbe": "<=",
}


class GraphMapper:
    def __init__(
        self,
        symbol_map: dict[int, str] | None = None,
        human_readable: bool = True,
    ):
        self.symbol_map = symbol_map or {}
        self.human_readable = human_readable

    def map_function(
        self, function: Function, blocks: list[BasicBlock]
    ) -> FunctionGraphDTO:
        valid_block_ids = {b.id for b in blocks}
        graph_blocks = [self._map_block(b) for b in blocks]
        graph_edges = self._extract_edges(blocks, valid_block_ids)

        return FunctionGraphDTO(
            func_id=function.address,
            name=function.name,
            blocks=graph_blocks,
            edges=graph_edges,
        )

    def _map_block(self, block: BasicBlock) -> GraphBlockDTO:
        lines: list[str] = []
        for insn in block.instructions:
            asm_part = f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip()
            if self.human_readable:
                pseudo = self._lift_single(insn)
                if pseudo != f"{insn.mnemonic} {insn.op_str}".rstrip():
                    lines.append(f"{asm_part}   ; {pseudo}")
                else:
                    lines.append(asm_part)
            else:
                lines.append(asm_part)

        return GraphBlockDTO(
            id=block.id,
            header=f"loc_{block.start_address:x}",
            display_text="\n".join(lines),
        )

    def _extract_edges(
        self, blocks: list[BasicBlock], valid_block_ids: set[int]
    ) -> list[GraphEdgeDTO]:
        edges: list[GraphEdgeDTO] = []

        for block in blocks:
            if not block.instructions:
                continue

            last = block.instructions[-1]
            mnemonic = last.mnemonic.lower()

            if mnemonic in RETURN_INSNS:
                continue

            if mnemonic in UNCONDITIONAL_JUMPS:
                target = self._parse_target_address(last.op_str)
                if target in valid_block_ids:
                    edges.append(GraphEdgeDTO(block.id, target, "unconditional"))
                continue

            if mnemonic in CONDITIONAL_JUMPS:
                target = self._parse_target_address(last.op_str)
                if target in valid_block_ids:
                    edges.append(GraphEdgeDTO(block.id, target, "true"))
                if block.end_address in valid_block_ids:
                    edges.append(GraphEdgeDTO(block.id, block.end_address, "false"))
                continue

            if block.end_address in valid_block_ids:
                edges.append(GraphEdgeDTO(block.id, block.end_address, "fallthrough"))

        return edges

    def _lift_single(self, insn: Instruction) -> str:
        m = insn.mnemonic.lower()
        ops = self._split_ops(insn.op_str)

        if m == "mov" and len(ops) == 2:
            return f"{ops[0]} = {ops[1]}"
        if m == "lea" and len(ops) == 2:
            return f"{ops[0]} = &{ops[1]}"
        if m == "add" and len(ops) == 2:
            return f"{ops[0]} += {ops[1]}"
        if m == "sub" and len(ops) == 2:
            return f"{ops[0]} -= {ops[1]}"
        if m == "xor" and len(ops) == 2 and ops[0] == ops[1]:
            return f"{ops[0]} = 0"
        if m == "call" and len(ops) == 1:
            target = self._parse_target_address(ops[0])
            if target is not None:
                name = self.symbol_map.get(target, f"sub_{target:x}")
                return f"{name}()"
        if m in {"ret", "retn"}:
            return "return rax"

        return f"{insn.mnemonic} {insn.op_str}".rstrip()

    @staticmethod
    def _split_ops(op_str: str) -> list[str]:
        return [op.strip() for op in op_str.split(",")] if op_str else []

    @staticmethod
    def _parse_target_address(op_str: str) -> int | None:
        try:
            return int(op_str.strip(), 16)
        except ValueError:
            return None