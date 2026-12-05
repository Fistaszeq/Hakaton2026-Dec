from dataclasses import dataclass, field

@dataclass
class Instruction:
    address: int
    size: int
    mnemonic: str
    op_str: str
    raw_bytes: bytes

@dataclass
class BasicBlock:
    id: int
    start_address: int
    end_address: int
    raw_bytes: bytes
    instructions: list[Instruction] = field(default_factory=list)

@dataclass
class Function:
    name: str
    address: int
    size: int

@dataclass
class MemorySegment:
    vaddr: int
    size: int
    data: bytes
    flags: int