import copy
import tkinter as tk
from tkinter import messagebox
from PIL import Image, ImageTk

from .models import FunctionGraphDTO, GraphBlockDTO
from . import theme
from .graph_renderer import CFGGraphRenderer
from .floating_picker import DraggableFunctionPicker


class CFGViewerApp:
    def __init__(
        self,
        root: tk.Tk,
        func_graph: FunctionGraphDTO,
        execution_trace: list[int] | None = None,
        available_functions: list[FunctionGraphDTO] | None = None
    ):
        self.root = root
        self.func_graph: FunctionGraphDTO = copy.deepcopy(func_graph)
        self.blocks_by_id: dict[int, GraphBlockDTO] = {b.id: b for b in self.func_graph.blocks}
        self.renderer = CFGGraphRenderer()

        if available_functions and len(available_functions) > 0:
            self.available_functions = available_functions
        else:
            self.available_functions = [self.func_graph] + theme.create_default_functions()

        if execution_trace is not None:
            self.execution_trace = [bid for bid in execution_trace if bid in self.blocks_by_id]
        else:
            self.execution_trace = [
                b.id for b in self.func_graph.blocks
                if "nie wykonany" not in b.header.lower()
            ]

        self.current_step_idx: int = -1
        self.manual_highlight_id: int | None = None
        self.selected_edit_block_id: int | None = None
        self.is_playing: bool = False
        self.play_after_id: str | None = None

        self.zoom_level: float = 1.0
        self.original_image: Image.Image | None = None
        self.tk_image: ImageTk.PhotoImage | None = None

        self.root.title(f"CFG Manager & Editor — {self.func_graph.name} (ID: {self.func_graph.func_id})")
        self.root.geometry("1420x900")
        self.root.configure(bg=theme.BG_DARK)

        self._build_ui()
        self._populate_trace_list()
        self._load_block_into_inspector(None)
        self.render_and_display()

    def _build_ui(self):
        # --- GÓRNY PASEK NARZĘDZIOWY ---
        toolbar = tk.Frame(
            self.root, bg=theme.BG_PANEL, pady=10, padx=15,
            highlightbackground=theme.GREEN_BRIGHT, highlightthickness=1
        )
        toolbar.pack(side=tk.TOP, fill=tk.X)

        tk.Label(
            toolbar,
            text=f"Funkcja: {self.func_graph.name}  |  ID bloku:",
            bg=theme.BG_PANEL, fg=theme.TEXT_WHITE, font=(theme.FONT_MONO, 11, "bold")
        ).pack(side=tk.LEFT, padx=(0, 8))

        self.id_entry = tk.Entry(
            toolbar, width=8, bg=theme.BG_DARK, fg=theme.GREEN_ACCENT,
            insertbackground=theme.TEXT_WHITE, font=(theme.FONT_MONO, 12, "bold"),
            relief=tk.FLAT, highlightbackground=theme.GREEN_BRIGHT, highlightthickness=1
        )
        self.id_entry.pack(side=tk.LEFT, padx=4)
        self.id_entry.bind("<Return>", lambda event: self.on_highlight())

        tk.Button(
            toolbar, text="Podświetl ID", command=self.on_highlight,
            bg=theme.BG_HOVER, fg=theme.TEXT_WHITE, activebackground="#30363d",
            font=(theme.FONT_MONO, 10), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=4)

        tk.Button(
            toolbar, text="↺ Resetuj (Szare)", command=self.on_clear,
            bg=theme.BG_HOVER, fg=theme.TEXT_LIGHT, activebackground="#30363d",
            font=(theme.FONT_MONO, 10), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=(4, 20))

        # --- STEROWANIE SYMULACJĄ ---
        tk.Label(
            toolbar, text="Symulacja:",
            bg=theme.BG_PANEL, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 10, "bold")
        ).pack(side=tk.LEFT, padx=(10, 6))

        tk.Button(
            toolbar, text="◀ Wstecz", command=self.prev_step,
            bg=theme.BG_HOVER, fg=theme.TEXT_WHITE, activebackground="#30363d",
            font=(theme.FONT_MONO, 10), relief=tk.FLAT, padx=8, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar, text="Następny ▶", command=self.next_step,
            bg=theme.GREEN_PRIMARY, fg=theme.TEXT_WHITE, activebackground=theme.GREEN_BRIGHT,
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=8, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=3)

        self.btn_play = tk.Button(
            toolbar, text="▶ AUTO-START", command=self.toggle_autoplay,
            bg=theme.GREEN_BRIGHT, fg=theme.TEXT_WHITE, activebackground=theme.GREEN_ACCENT,
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2"
        )
        self.btn_play.pack(side=tk.LEFT, padx=8)

        tk.Button(
            toolbar, text="✔ Zatwierdź i zwróć dane", command=self._finish_and_return,
            bg=theme.BLUE_BTN, fg=theme.TEXT_WHITE, activebackground="#388bfd",
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2"
        ).pack(side=tk.RIGHT, padx=5)

        # --- PODZIAŁ EKRANU ---
        main_paned = tk.PanedWindow(
            self.root, orient=tk.HORIZONTAL, bg="#30363d",
            sashwidth=4, sashrelief=tk.FLAT
        )
        main_paned.pack(fill=tk.BOTH, expand=True)

        # LEWO: GRAF + PŁYWAJĄCE OKIENKO FUNKCJI
        self.canvas_frame = tk.Frame(main_paned, bg=theme.BG_DARK)
        main_paned.add(self.canvas_frame, width=920)

        self.v_scroll = tk.Scrollbar(self.canvas_frame, orient=tk.VERTICAL)
        self.h_scroll = tk.Scrollbar(self.canvas_frame, orient=tk.HORIZONTAL)

        self.canvas = tk.Canvas(
            self.canvas_frame, bg=theme.BG_DARK, highlightthickness=0,
            yscrollcommand=self.v_scroll.set, xscrollcommand=self.h_scroll.set
        )
        self.v_scroll.config(command=self.canvas.yview)
        self.h_scroll.config(command=self.canvas.xview)

        self.v_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.h_scroll.pack(side=tk.BOTTOM, fill=tk.X)
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.canvas.bind("<ButtonPress-1>", self._on_pan_start)
        self.canvas.bind("<B1-Motion>", self._on_pan_move)
        self.canvas.bind("<MouseWheel>", self._on_zoom)
        self.canvas.bind("<Button-4>", self._on_zoom_linux)
        self.canvas.bind("<Button-5>", self._on_zoom_linux)

        self.function_picker = DraggableFunctionPicker(
            parent=self.canvas_frame,
            available_functions=self.available_functions,
            on_select_function=self.insert_function_into_selected_block
        )

        # PRAWO: LISTA KROKÓW I EDYTOR BLOKU
        side_panel = tk.Frame(main_paned, bg=theme.BG_PANEL, padx=14, pady=12)
        main_paned.add(side_panel, width=480)

        tk.Label(
            side_panel, text="ŚLAD WYKONANIA (KLIKNIJ KROK):",
            bg=theme.BG_PANEL, fg=theme.GREEN_ACCENT, font=(theme.FONT_MONO, 10, "bold"), anchor="w"
        ).pack(fill=tk.X, pady=(0, 6))

        list_frame = tk.Frame(side_panel, bg=theme.BG_DARK)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        list_scroll = tk.Scrollbar(list_frame, orient=tk.VERTICAL)
        self.trace_listbox = tk.Listbox(
            list_frame,
            bg=theme.BG_DARK, fg=theme.TEXT_LIGHT,
            selectbackground=theme.GREEN_PRIMARY, selectforeground=theme.TEXT_WHITE,
            font=(theme.FONT_MONO, 10), relief=tk.FLAT,
            highlightbackground="#30363d", highlightthickness=1,
            yscrollcommand=list_scroll.set
        )
        list_scroll.config(command=self.trace_listbox.yview)
        list_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.trace_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.trace_listbox.bind("<<ListboxSelect>>", self._on_trace_select)

        # --- INSPEKTOR / EDYTOR BLOKU ---
        edit_header_bar = tk.Frame(side_panel, bg=theme.BG_PANEL)
        edit_header_bar.pack(fill=tk.X, pady=(0, 4))

        self.inspector_title = tk.Label(
            edit_header_bar, text="INSPEKTOR BLOKU (kliknij pole, aby edytować):",
            bg=theme.BG_PANEL, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 9, "bold"), anchor="w"
        )
        self.inspector_title.pack(side=tk.LEFT)

        tk.Label(
            side_panel, text="Header:",
            bg=theme.BG_PANEL, fg=theme.GRAY_MUTED, font=(theme.FONT_MONO, 9), anchor="w"
        ).pack(fill=tk.X)

        self.header_entry = tk.Entry(
            side_panel,
            bg=theme.BG_PANEL, fg=theme.TEXT_LIGHT,
            insertbackground=theme.GREEN_ACCENT,
            font=(theme.FONT_MONO, 10, "bold"),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=theme.BG_PANEL,
            highlightcolor=theme.GREEN_BRIGHT,
            cursor="xterm"
        )
        self.header_entry.pack(fill=tk.X, pady=(0, 8), ipady=3)
        self.header_entry.bind("<FocusIn>", self._on_editor_focus_in)
        self.header_entry.bind("<KeyRelease>", self._on_editor_modified)

        tk.Label(
            side_panel, text="Kod (display_text):",
            bg=theme.BG_PANEL, fg=theme.GRAY_MUTED, font=(theme.FONT_MONO, 9), anchor="w"
        ).pack(fill=tk.X)

        self.code_text = tk.Text(
            side_panel, height=13,
            bg=theme.BG_DARK, fg=theme.TEXT_CODE,
            insertbackground=theme.GREEN_ACCENT,
            font=(theme.FONT_MONO, 10),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=theme.BG_HOVER,
            highlightcolor=theme.GREEN_BRIGHT,
            padx=10, pady=8,
            cursor="xterm"
        )
        self.code_text.pack(fill=tk.X)
        self.code_text.bind("<FocusIn>", self._on_editor_focus_in)
        self.code_text.bind("<KeyRelease>", self._on_editor_modified)
        self.code_text.bind("<Control-s>", lambda e: self.save_block_changes())

        save_bar = tk.Frame(side_panel, bg=theme.BG_PANEL, pady=8)
        save_bar.pack(fill=tk.X)

        self.edit_hint_label = tk.Label(
            save_bar, text="Wybierz blok, aby edytować lub wstawić funkcję",
            bg=theme.BG_PANEL, fg=theme.GRAY_MUTED, font=(theme.FONT_MONO, 9)
        )
        self.edit_hint_label.pack(side=tk.LEFT)

        self.btn_save = tk.Button(
            save_bar,
            text="💾 Save",
            command=self.save_block_changes,
            bg=theme.BG_HOVER,
            fg=theme.TEXT_SECONDARY,
            activebackground=theme.GREEN_BRIGHT,
            activeforeground=theme.TEXT_WHITE,
            font=(theme.FONT_MONO, 10, "bold"),
            relief=tk.FLAT,
            padx=14,
            pady=4,
            cursor="hand2",
            state=tk.DISABLED
        )
        self.btn_save.pack(side=tk.RIGHT)

        self.status_var = tk.StringVar(value="Stan początkowy (szary). Wybierz blok lub kliknij '▶ AUTO-START'.")
        tk.Label(
            self.root, textvariable=self.status_var,
            bg=theme.BG_PANEL, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 9), anchor="w", padx=10, pady=4
        ).pack(side=tk.BOTTOM, fill=tk.X)

    def insert_function_into_selected_block(self, func_dto: FunctionGraphDTO):
        if self.selected_edit_block_id is None:
            messagebox.showinfo(
                "Wybierz blok",
                "Najpierw kliknij blok (na liście kroków po prawej lub wpisz jego ID u góry), do którego chcesz wstawić funkcję."
            )
            return

        self.code_text.config(state=tk.NORMAL, bg=theme.BG_DARK)
        self.code_text.focus_set()

        call_instruction = f"call {func_dto.name}(); // [func_id: {func_dto.func_id}]"
        current_code = self.code_text.get("1.0", "end-1c")

        if current_code.strip():
            lines = current_code.splitlines()
            if lines and lines[-1].strip().startswith("return"):
                lines.insert(-1, call_instruction)
                updated_code = "\n".join(lines)
            else:
                updated_code = current_code + "\n" + call_instruction
        else:
            updated_code = call_instruction

        self.code_text.delete("1.0", tk.END)
        self.code_text.insert("1.0", updated_code)

        self._on_editor_modified(None)
        self.edit_hint_label.config(
            text=f"Wstawiono {func_dto.name}() — kliknij Save lub Ctrl+S",
            fg=theme.GREEN_ACCENT
        )
        self.status_var.set(f"Dodano wywołanie '{func_dto.name}()' do bloku ID: {self.selected_edit_block_id}.")

    def _populate_trace_list(self):
        self.trace_listbox.delete(0, tk.END)
        for step_num, block_id in enumerate(self.execution_trace, start=1):
            block = self.blocks_by_id[block_id]
            first_line = block.display_text.splitlines()[0] if block.display_text else ""
            if len(first_line) > 32:
                first_line = first_line[:29] + "..."
            self.trace_listbox.insert(tk.END, f"Krok {step_num:02d} -> [ID: {block_id}] {first_line}")

    def _load_block_into_inspector(self, block_id: int | None):
        self.selected_edit_block_id = block_id
        self.function_picker.set_target_block(block_id)

        self.header_entry.config(state=tk.NORMAL, bg=theme.BG_PANEL)
        self.code_text.config(state=tk.NORMAL, bg=theme.BG_DARK)

        self.header_entry.delete(0, tk.END)
        self.code_text.delete("1.0", tk.END)

        if block_id is not None and block_id in self.blocks_by_id:
            block = self.blocks_by_id[block_id]
            self.inspector_title.config(
                text=f"BLOK ID: {block.id} (edytujesz ten blok)",
                fg=theme.GREEN_ACCENT
            )
            self.header_entry.insert(0, block.header)
            self.code_text.insert(tk.END, block.display_text)
            self.edit_hint_label.config(text="Kliknij pole lub wstaw funkcję z lewej", fg=theme.TEXT_SECONDARY)
            self.btn_save.config(state=tk.NORMAL, bg=theme.BG_HOVER, fg=theme.TEXT_LIGHT, text="💾 Save")
        else:
            self.inspector_title.config(text="INSPEKTOR BLOKU (brak wybranego bloku)", fg=theme.TEXT_SECONDARY)
            self.code_text.insert(tk.END, "Wybierz blok z listy lub wpisz jego ID u góry...")
            self.header_entry.config(state=tk.DISABLED)
            self.code_text.config(state=tk.DISABLED)
            self.edit_hint_label.config(text="", fg=theme.GRAY_MUTED)
            self.btn_save.config(state=tk.DISABLED, bg=theme.BG_HOVER, fg=theme.GRAY_BORDER, text="💾 Save")

    def _on_editor_focus_in(self, event):
        if self.selected_edit_block_id is None:
            return
        self.header_entry.config(bg=theme.BG_DARK)
        self.edit_hint_label.config(text="Tryb edycji aktywny (Ctrl+S lub Save)", fg=theme.GREEN_ACCENT)

    def _on_editor_modified(self, event):
        if self.selected_edit_block_id is None:
            return
        self.btn_save.config(bg=theme.GREEN_PRIMARY, fg=theme.TEXT_WHITE, text="💾 Save*")

    def save_block_changes(self):
        if self.selected_edit_block_id is None:
            return

        block = self.blocks_by_id[self.selected_edit_block_id]
        block.header = self.header_entry.get()
        block.display_text = self.code_text.get("1.0", "end-1c")

        self._populate_trace_list()
        if 0 <= self.current_step_idx < len(self.execution_trace):
            self.trace_listbox.selection_set(self.current_step_idx)

        self.btn_save.config(bg=theme.BG_HOVER, fg=theme.GREEN_ACCENT, text="✔ Saved")
        self.edit_hint_label.config(text=f"Zapisano zmiany w bloku ID: {block.id}", fg=theme.GREEN_ACCENT)
        self.status_var.set(f"Zaktualizowano blok ID: {block.id}.")

        self.canvas.focus_set()
        self.header_entry.config(bg=theme.BG_PANEL)
        self.render_and_display()

    def _get_visited_state(self):
        if self.current_step_idx < 0:
            return set(), set(), self.manual_highlight_id

        executed_so_far = self.execution_trace[: self.current_step_idx + 1]
        visited_blocks = set(executed_so_far)
        visited_edges = {
            (executed_so_far[i], executed_so_far[i + 1])
            for i in range(len(executed_so_far) - 1)
        }
        active_block_id = (
            self.manual_highlight_id
            if self.manual_highlight_id is not None
            else executed_so_far[-1]
        )
        return visited_blocks, visited_edges, active_block_id

    def render_and_display(self):
        visited_blocks, visited_edges, active_block_id = self._get_visited_state()
        self.original_image = self.renderer.render_to_image(
            self.func_graph, visited_blocks, visited_edges, active_block_id
        )
        self._update_canvas_image()

    def _update_canvas_image(self):
        if not self.original_image:
            return
        w, h = self.original_image.size
        new_w, new_h = max(1, int(w * self.zoom_level)), max(1, int(h * self.zoom_level))
        resized = self.original_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
        self.tk_image = ImageTk.PhotoImage(resized)

        self.canvas.delete("all")
        self.canvas.create_image(230, 20, anchor=tk.NW, image=self.tk_image)
        self.canvas.config(scrollregion=(0, 0, new_w + 260, new_h + 40))

    # --- STEROWANIE KROKAMI ---
    def _select_step(self, step_idx: int):
        if not self.execution_trace:
            return
        self.manual_highlight_id = None
        self.current_step_idx = step_idx
        block_id = self.execution_trace[step_idx]

        self.trace_listbox.selection_clear(0, tk.END)
        self.trace_listbox.selection_set(step_idx)
        self.trace_listbox.see(step_idx)

        self._load_block_into_inspector(block_id)
        self.status_var.set(f"Krok {step_idx + 1}/{len(self.execution_trace)} — Blok ID: {block_id}")
        self.render_and_display()

    def next_step(self):
        if not self.execution_trace:
            return
        if self.current_step_idx >= len(self.execution_trace) - 1:
            if self.is_playing:
                self.toggle_autoplay()
                self.status_var.set("Zakończono przejście przez program.")
            return
        self._select_step(self.current_step_idx + 1)

    def prev_step(self):
        if not self.execution_trace:
            return
        if self.current_step_idx <= 0:
            self.on_clear()
            return
        self._select_step(self.current_step_idx - 1)

    def toggle_autoplay(self):
        if self.is_playing:
            self.is_playing = False
            self.btn_play.config(text="▶ AUTO-START", bg=theme.GREEN_BRIGHT)
            if self.play_after_id:
                self.root.after_cancel(self.play_after_id)
        else:
            if not self.execution_trace:
                return
            if self.current_step_idx >= len(self.execution_trace) - 1:
                self.current_step_idx = -1
                self.render_and_display()

            self.is_playing = True
            self.btn_play.config(text="⏸ PAUZA", bg=theme.AMBER_PAUSE)
            self._autoplay_tick()

    def _autoplay_tick(self):
        if not self.is_playing:
            return
        self.next_step()
        if self.is_playing:
            self.play_after_id = self.root.after(900, self._autoplay_tick)

    def _on_trace_select(self, event):
        selection = self.trace_listbox.curselection()
        if selection:
            self._select_step(selection[0])

    def on_highlight(self):
        raw_val = self.id_entry.get().strip()
        if not raw_val.isdigit():
            messagebox.showwarning("Błędne ID", "Wpisz poprawny numer ID bloku (liczba całkowita).")
            return

        target_id = int(raw_val)
        if target_id not in self.blocks_by_id:
            messagebox.showinfo(
                "Brak bloku",
                f"Blok o ID {target_id} nie istnieje.\nDostępne ID: {sorted(self.blocks_by_id.keys())}"
            )
            return

        self.manual_highlight_id = target_id
        self._load_block_into_inspector(target_id)
        visited_blocks, _, _ = self._get_visited_state()
        stan = "WYKONANY (zielony)" if target_id in visited_blocks else "NIEWYKONANY (pozostaje szary)"
        self.status_var.set(f"Wybrano blok ID: {target_id} [{stan}]")
        self.render_and_display()

    def on_clear(self):
        if self.is_playing:
            self.toggle_autoplay()
        self.manual_highlight_id = None
        self.current_step_idx = -1
        self.id_entry.delete(0, tk.END)
        self.trace_listbox.selection_clear(0, tk.END)
        self._load_block_into_inspector(None)
        self.status_var.set("Zresetowano — wszystkie bloki szare.")
        self.render_and_display()

    def _finish_and_return(self):
        if self.is_playing:
            self.toggle_autoplay()
        self.root.destroy()

    # --- MYSZ ---
    def _on_pan_start(self, event):
        self.canvas.scan_mark(event.x, event.y)

    def _on_pan_move(self, event):
        self.canvas.scan_dragto(event.x, event.y, gain=1)

    def _on_zoom(self, event):
        self.zoom_level = min(3.0, self.zoom_level * 1.1) if event.delta > 0 else max(0.2, self.zoom_level / 1.1)
        self._update_canvas_image()

    def _on_zoom_linux(self, event):
        if event.num == 4:
            self.zoom_level = min(3.0, self.zoom_level * 1.1)
        elif event.num == 5:
            self.zoom_level = max(0.2, self.zoom_level / 1.1)
        self._update_canvas_image()