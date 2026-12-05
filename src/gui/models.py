from dataclasses import dataclass
from typing import Literal

@dataclass
class GraphBlockDTO:
    id: int
    header: str
    display_text: str

@dataclass
class GraphEdgeDTO:
    source_id: int
    target_id: int
    edge_type: Literal["true", "false", "unconditional", "fallthrough"]

@dataclass
class FunctionGraphDTO:
    func_id: int
    name: str
    blocks: list[GraphBlockDTO]
    edges: list[GraphEdgeDTO]