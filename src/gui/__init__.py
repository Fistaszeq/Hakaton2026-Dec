import tkinter as tk
from .models import FunctionGraphDTO, GraphBlockDTO, GraphEdgeDTO
from .viewer_app import CFGViewerApp


def otworz_okno_grafu(
    func_graph: FunctionGraphDTO,
    available_functions: list[FunctionGraphDTO] | None = None,
    on_ready=None,
    **kwargs,
) -> None:
    root = tk.Tk()
    app = CFGViewerApp(
        root=root,
        func_graph=func_graph,
        available_functions=available_functions,
        **kwargs,
    )
    if on_ready is not None:
        root.after(50, lambda: on_ready(app))
    root.mainloop()


__all__ = [
    "CFGViewerApp",
    "FunctionGraphDTO",
    "GraphBlockDTO",
    "GraphEdgeDTO",
    "otworz_okno_grafu",
]