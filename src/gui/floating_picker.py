import tkinter as tk
from typing import Callable

from .models import FunctionGraphDTO
from . import theme


class DraggableFunctionPicker:
    """Pływające, przeciągalne okienko wyboru funkcji do wstawienia w edytowany blok."""

    def __init__(
        self,
        parent: tk.Frame,
        available_functions: list[FunctionGraphDTO],
        on_select_function: Callable[[FunctionGraphDTO], None]
    ):
        self.parent = parent
        self.on_select_function = on_select_function
        self._drag_start_x = 0
        self._drag_start_y = 0

        self.frame = tk.Frame(
            parent,
            bg=theme.BG_PANEL,
            highlightbackground=theme.GREEN_BRIGHT,
            highlightthickness=1
        )
        self.frame.place(x=16, y=16)

        drag_bar = tk.Frame(self.frame, bg=theme.BG_HEADER_ACTIVE, padx=8, pady=5, cursor="fleur")
        drag_bar.pack(fill=tk.X)

        drag_label = tk.Label(
            drag_bar,
            text="⠿ ƒ WSTAW FUNKCJĘ DO BLOKU",
            bg=theme.BG_HEADER_ACTIVE,
            fg=theme.GREEN_ACCENT,
            font=(theme.FONT_MONO, 9, "bold"),
            anchor="w",
            cursor="fleur"
        )
        drag_label.pack(fill=tk.X)

        for widget in (drag_bar, drag_label):
            widget.bind("<ButtonPress-1>", self._on_drag_start)
            widget.bind("<B1-Motion>", self._on_drag_move)

        content_frame = tk.Frame(self.frame, bg=theme.BG_PANEL, padx=10, pady=8)
        content_frame.pack(fill=tk.BOTH, expand=True)

        self.hint_label = tk.Label(
            content_frame,
            text="Kliknij blok, potem funkcję:",
            bg=theme.BG_PANEL,
            fg=theme.TEXT_SECONDARY,
            font=(theme.FONT_MONO, 8),
            anchor="w"
        )
        self.hint_label.pack(fill=tk.X, pady=(0, 6))

        for func_dto in available_functions:
            btn_text = f"+ {func_dto.name}()  [ID:{func_dto.func_id}]"
            btn = tk.Button(
                content_frame,
                text=btn_text,
                command=lambda f=func_dto: self.on_select_function(f),
                bg=theme.BG_DARK,
                fg=theme.TEXT_CODE,
                activebackground=theme.GREEN_PRIMARY,
                activeforeground=theme.TEXT_WHITE,
                font=(theme.FONT_MONO, 9),
                relief=tk.FLAT,
                anchor="w",
                padx=8,
                pady=3,
                cursor="hand2"
            )
            btn.pack(fill=tk.X, pady=2)

    def set_target_block(self, block_id: int | None):
        if block_id is not None:
            self.hint_label.config(text=f"Aktywny cel: Blok ID {block_id}", fg=theme.GREEN_ACCENT)
        else:
            self.hint_label.config(text="Kliknij blok, potem funkcję:", fg=theme.TEXT_SECONDARY)

    def _on_drag_start(self, event):
        self._drag_start_x = event.x
        self._drag_start_y = event.y
        self.frame.lift()

    def _on_drag_move(self, event):
        dx = event.x - self._drag_start_x
        dy = event.y - self._drag_start_y

        new_x = self.frame.winfo_x() + dx
        new_y = self.frame.winfo_y() + dy

        max_x = max(0, self.parent.winfo_width() - self.frame.winfo_width() - 18)
        max_y = max(0, self.parent.winfo_height() - self.frame.winfo_height() - 18)

        new_x = max(4, min(new_x, max_x))
        new_y = max(4, min(new_y, max_y))

        self.frame.place(x=new_x, y=new_y)