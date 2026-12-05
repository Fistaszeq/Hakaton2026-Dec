import io
import graphviz
from PIL import Image

from .models import FunctionGraphDTO
from . import theme


class CFGGraphRenderer:
    """Buduje i renderuje graf przepływu sterowania (CFG) za pomocą Graphviz."""

    def render_to_image(
        self,
        func_graph: FunctionGraphDTO,
        visited_blocks: set[int],
        visited_edges: set[tuple[int, int]],
        active_block_id: int | None
    ) -> Image.Image:
        dot = self._build_dot(func_graph, visited_blocks, visited_edges, active_block_id)
        png_bytes = dot.pipe(format="png")
        return Image.open(io.BytesIO(png_bytes))

    def _build_dot(
        self,
        func_graph: FunctionGraphDTO,
        visited_blocks: set[int],
        visited_edges: set[tuple[int, int]],
        active_block_id: int | None
    ) -> graphviz.Digraph:
        dot = graphviz.Digraph(format="png")
        dot.attr(
            bgcolor=theme.BG_DARK,
            rankdir="TB",
            splines="true",
            nodesep="0.45",
            ranksep="0.55"
        )
        dot.attr(
            "node",
            shape="box",
            style="filled,rounded",
            fontname=theme.FONT_MONO,
            fontsize="10",
            margin="0.20,0.14"
        )
        dot.attr(
            "edge",
            fontname=theme.FONT_MONO,
            fontsize="9",
            penwidth="1.5"
        )

        for block in func_graph.blocks:
            node_name = str(block.id)
            escaped_text = block.display_text.replace("\\", "\\\\").replace('"', '\\"')
            lines = [line for line in escaped_text.splitlines()]
            body = "\\l".join(lines) + "\\l" if lines else ""

            is_visited = block.id in visited_blocks
            is_active = block.id == active_block_id

            status_str = "[ wykonany ]" if is_visited else "[ nie wykonany ]"
            custom_header = f" | {block.header.strip()}" if block.header.strip() else ""
            label = f"[ID: {block.id}] {status_str}{custom_header}\\l{body}"

            if is_active and is_visited:
                dot.node(
                    node_name, label=label,
                    fillcolor=theme.GREEN_ACTIVE_FILL,
                    color=theme.RED_HIGHLIGHT,
                    fontcolor=theme.TEXT_WHITE,
                    penwidth="3.5"
                )
            elif is_active and not is_visited:
                dot.node(
                    node_name, label=label,
                    fillcolor=theme.BG_PANEL,
                    color=theme.RED_HIGHLIGHT,
                    fontcolor=theme.TEXT_SECONDARY,
                    penwidth="3.5"
                )
            elif is_visited:
                dot.node(
                    node_name, label=label,
                    fillcolor=theme.GREEN_VISITED_FILL,
                    color=theme.GREEN_BRIGHT,
                    fontcolor=theme.TEXT_CODE,
                    penwidth="2.0"
                )
            else:
                dot.node(
                    node_name, label=label,
                    fillcolor=theme.BG_PANEL,
                    color=theme.GRAY_BORDER,
                    fontcolor=theme.TEXT_SECONDARY,
                    penwidth="1.2"
                )

        for edge in func_graph.edges:
            src, dst, etype = str(edge.source_id), str(edge.target_id), edge.edge_type
            is_edge_visited = (edge.source_id, edge.target_id) in visited_edges

            if is_edge_visited:
                penw = "2.4"
                style = "solid"
                if etype == "true":
                    dot.edge(src, dst, label=" true", color=theme.GREEN_ACCENT, fontcolor=theme.GREEN_ACCENT, penwidth=penw, style=style)
                elif etype == "false":
                    dot.edge(src, dst, label=" false", color=theme.RED_FALSE, fontcolor=theme.RED_FALSE, penwidth=penw, style=style)
                elif etype == "unconditional":
                    dot.edge(src, dst, label=" jump", color=theme.BLUE_JUMP, fontcolor=theme.BLUE_JUMP, penwidth=penw, style=style)
                else:
                    dot.edge(src, dst, color=theme.GREEN_ACCENT, penwidth=penw, style=style)
            else:
                lbl = f" {etype}" if etype in ("true", "false") else ""
                dot.edge(src, dst, label=lbl, color=theme.GRAY_BORDER, fontcolor=theme.GRAY_MUTED, penwidth="1.2", style="dashed")

        return dot