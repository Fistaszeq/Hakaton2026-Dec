import tkinter as tk
from .models import FunctionGraphDTO, GraphBlockDTO, GraphEdgeDTO
from .viewer_app import CFGViewerApp


def otworz_okno_grafu(
    func_graph: FunctionGraphDTO,
    execution_trace: list[int] | None = None,
    available_functions: list[FunctionGraphDTO] | None = None
) -> FunctionGraphDTO:
    """
    Otwiera okno podglądu i edycji grafu CFG.
    Zwraca zaktualizowany obiekt FunctionGraphDTO po zamknięciu okna.
    """
    root = tk.Tk()
    app = CFGViewerApp(root, func_graph, execution_trace, available_functions)
    root.mainloop()
    return app.func_graph


__all__ = [
    "otworz_okno_grafu",
    "CFGViewerApp",
    "FunctionGraphDTO",
    "GraphBlockDTO",
    "GraphEdgeDTO",
]