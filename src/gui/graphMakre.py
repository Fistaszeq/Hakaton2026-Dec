import copy
import io
import tkinter as tk
from tkinter import messagebox
import graphviz
from PIL import Image, ImageTk

from models import FunctionGraphDTO, GraphBlockDTO, GraphEdgeDTO


class CFGViewerApp:
    def __init__(
        self,
        root: tk.Tk,
        func_graph: FunctionGraphDTO,
        execution_trace: list[int] | None = None
    ):
        self.root = root
        # Pracujemy na głębokiej kopii, aby nie uszkodzić oryginału przed zatwierdzeniem,
        # a na końcu zwracamy kompletną strukturę FunctionGraphDTO w identycznym formacie.
        self.func_graph: FunctionGraphDTO = copy.deepcopy(func_graph)
        self.blocks_by_id: dict[int, GraphBlockDTO] = {b.id: b for b in self.func_graph.blocks}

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
        self.root.configure(bg="#0d1117")

        self._build_ui()
        self._populate_trace_list()
        self._load_block_into_inspector(None)
        self.render_and_display()

    def _build_ui(self):
        # --- GÓRNY PASEK NARZĘDZIOWY ---
        toolbar = tk.Frame(
            self.root, bg="#161b22", pady=10, padx=15,
            highlightbackground="#2ea043", highlightthickness=1
        )
        toolbar.pack(side=tk.TOP, fill=tk.X)

        tk.Label(
            toolbar,
            text=f"Funkcja: {self.func_graph.name}  |  ID bloku:",
            bg="#161b22", fg="#ffffff", font=("Consolas", 11, "bold")
        ).pack(side=tk.LEFT, padx=(0, 8))

        self.id_entry = tk.Entry(
            toolbar, width=8, bg="#0d1117", fg="#3fb950",
            insertbackground="#ffffff", font=("Consolas", 12, "bold"),
            relief=tk.FLAT, highlightbackground="#2ea043", highlightthickness=1
        )
        self.id_entry.pack(side=tk.LEFT, padx=4)
        self.id_entry.bind("<Return>", lambda event: self.on_highlight())

        tk.Button(
            toolbar, text="Podświetl ID", command=self.on_highlight,
            bg="#21262d", fg="#ffffff", activebackground="#30363d",
            font=("Consolas", 10), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=4)

        tk.Button(
            toolbar, text="↺ Resetuj (Szare)", command=self.on_clear,
            bg="#21262d", fg="#c9d1d9", activebackground="#30363d",
            font=("Consolas", 10), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=(4, 20))

        # --- STEROWANIE SYMULACJĄ ---
        tk.Label(
            toolbar, text="Symulacja:",
            bg="#161b22", fg="#8b949e", font=("Consolas", 10, "bold")
        ).pack(side=tk.LEFT, padx=(10, 6))

        tk.Button(
            toolbar, text="◀ Wstecz", command=self.prev_step,
            bg="#21262d", fg="#ffffff", activebackground="#30363d",
            font=("Consolas", 10), relief=tk.FLAT, padx=8, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar, text="Następny ▶", command=self.next_step,
            bg="#238636", fg="#ffffff", activebackground="#2ea043",
            font=("Consolas", 10, "bold"), relief=tk.FLAT, padx=8, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=3)

        self.btn_play = tk.Button(
            toolbar, text="▶ AUTO-START", command=self.toggle_autoplay,
            bg="#2ea043", fg="#ffffff", activebackground="#3fb950",
            font=("Consolas", 10, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2"
        )
        self.btn_play.pack(side=tk.LEFT, padx=8)

        # Przycisk zatwierdzenia i powrotu do kompilacji
        tk.Button(
            toolbar, text="✔ Zatwierdź i zwróć dane", command=self._finish_and_return,
            bg="#1f6feb", fg="#ffffff", activebackground="#388bfd",
            font=("Consolas", 10, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2"
        ).pack(side=tk.RIGHT, padx=5)

        # --- PODZIAŁ EKRANU ---
        main_paned = tk.PanedWindow(
            self.root, orient=tk.HORIZONTAL, bg="#30363d",
            sashwidth=4, sashrelief=tk.FLAT
        )
        main_paned.pack(fill=tk.BOTH, expand=True)

        # LEWO: GRAF
        canvas_frame = tk.Frame(main_paned, bg="#0d1117")
        main_paned.add(canvas_frame, width=920)

        self.v_scroll = tk.Scrollbar(canvas_frame, orient=tk.VERTICAL)
        self.h_scroll = tk.Scrollbar(canvas_frame, orient=tk.HORIZONTAL)

        self.canvas = tk.Canvas(
            canvas_frame, bg="#0d1117", highlightthickness=0,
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

        # PRAWO: LISTA KROKÓW I DYSKRETNY EDYTOR BLOKU
        side_panel = tk.Frame(main_paned, bg="#161b22", padx=14, pady=12)
        main_paned.add(side_panel, width=480)

        tk.Label(
            side_panel, text="ŚLAD WYKONANIA (KLIKNIJ KROK):",
            bg="#161b22", fg="#3fb950", font=("Consolas", 10, "bold"), anchor="w"
        ).pack(fill=tk.X, pady=(0, 6))

        list_frame = tk.Frame(side_panel, bg="#0d1117")
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        list_scroll = tk.Scrollbar(list_frame, orient=tk.VERTICAL)
        self.trace_listbox = tk.Listbox(
            list_frame,
            bg="#0d1117", fg="#c9d1d9",
            selectbackground="#238636", selectforeground="#ffffff",
            font=("Consolas", 10), relief=tk.FLAT,
            highlightbackground="#30363d", highlightthickness=1,
            yscrollcommand=list_scroll.set
        )
        list_scroll.config(command=self.trace_listbox.yview)
        list_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.trace_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.trace_listbox.bind("<<ListboxSelect>>", self._on_trace_select)

        # --- SEKCJA PODGLĄDU / EDYCJI PO KLIKNIĘCIU ---
        edit_header_bar = tk.Frame(side_panel, bg="#161b22")
        edit_header_bar.pack(fill=tk.X, pady=(0, 4))

        self.inspector_title = tk.Label(
            edit_header_bar, text="INSPEKTOR BLOKU (kliknij pole, aby edytować):",
            bg="#161b22", fg="#8b949e", font=("Consolas", 9, "bold"), anchor="w"
        )
        self.inspector_title.pack(side=tk.LEFT)

        # Minimalistyczne pole nagłówka (wygląda jak zwykły tekst, aktywuje się po kliknięciu)
        tk.Label(
            side_panel, text="Header:",
            bg="#161b22", fg="#6e7681", font=("Consolas", 9), anchor="w"
        ).pack(fill=tk.X)

        self.header_entry = tk.Entry(
            side_panel,
            bg="#161b22", fg="#c9d1d9",
            insertbackground="#3fb950",
            font=("Consolas", 10, "bold"),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground="#161b22",   # Niewidoczna ramka w spoczynku
            highlightcolor="#2ea043",        # Zielona ramka po kliknięciu
            cursor="xterm"
        )
        self.header_entry.pack(fill=tk.X, pady=(0, 8), ipady=3)
        self.header_entry.bind("<FocusIn>", self._on_editor_focus_in)
        self.header_entry.bind("<KeyRelease>", self._on_editor_modified)

        # Minimalistyczne pole kodu bloku (display_text)
        tk.Label(
            side_panel, text="Kod (display_text):",
            bg="#161b22", fg="#6e7681", font=("Consolas", 9), anchor="w"
        ).pack(fill=tk.X)

        self.code_text = tk.Text(
            side_panel, height=13,
            bg="#0d1117", fg="#f0f6fc",
            insertbackground="#3fb950",
            font=("Consolas", 10),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground="#21262d",   # Bardzo subtelna obwódka w spoczynku
            highlightcolor="#2ea043",        # Wyraźna zielona ramka po kliknięciu
            padx=10, pady=8,
            cursor="xterm"
        )
        self.code_text.pack(fill=tk.X)
        self.code_text.bind("<FocusIn>", self._on_editor_focus_in)
        self.code_text.bind("<KeyRelease>", self._on_editor_modified)
        self.code_text.bind("<Control-s>", lambda e: self.save_block_changes())

        # Dolny pasek z przyciskiem SAVE (pojawia się / aktywuje przy edycji)
        save_bar = tk.Frame(side_panel, bg="#161b22", pady=8)
        save_bar.pack(fill=tk.X)

        self.edit_hint_label = tk.Label(
            save_bar, text="Kliknij tekst powyżej, aby zmodyfikować",
            bg="#161b22", fg="#6e7681", font=("Consolas", 9)
        )
        self.edit_hint_label.pack(side=tk.LEFT)

        self.btn_save = tk.Button(
            save_bar,
            text="💾 Save",
            command=self.save_block_changes,
            bg="#21262d",
            fg="#8b949e",
            activebackground="#2ea043",
            activeforeground="#ffffff",
            font=("Consolas", 10, "bold"),
            relief=tk.FLAT,
            padx=14,
            pady=4,
            cursor="hand2",
            state=tk.DISABLED
        )
        self.btn_save.pack(side=tk.RIGHT)

        # PASEK STATUSU
        self.status_var = tk.StringVar(value="Stan początkowy (szary). Kliknij '▶ AUTO-START' lub wybierz blok.")
        tk.Label(
            self.root, textvariable=self.status_var,
            bg="#161b22", fg="#8b949e", font=("Consolas", 9), anchor="w", padx=10, pady=4
        ).pack(side=tk.BOTTOM, fill=tk.X)

    def _populate_trace_list(self):
        self.trace_listbox.delete(0, tk.END)
        for step_num, block_id in enumerate(self.execution_trace, start=1):
            block = self.blocks_by_id[block_id]
            first_line = block.display_text.splitlines()[0] if block.display_text else ""
            if len(first_line) > 32:
                first_line = first_line[:29] + "..."
            self.trace_listbox.insert(tk.END, f"Krok {step_num:02d} -> [ID: {block_id}] {first_line}")

    def _load_block_into_inspector(self, block_id: int | None):
        """Wczytuje header i display_text wybranego bloku do dyskretnego edytora."""
        self.selected_edit_block_id = block_id
        self.header_entry.config(state=tk.NORMAL, bg="#161b22")
        self.code_text.config(state=tk.NORMAL, bg="#0d1117")

        self.header_entry.delete(0, tk.END)
        self.code_text.delete("1.0", tk.END)

        if block_id is not None and block_id in self.blocks_by_id:
            block = self.blocks_by_id[block_id]
            self.inspector_title.config(
                text=f"BLOK ID: {block.id} (kliknij pole, aby edytować)",
                fg="#3fb950"
            )
            self.header_entry.insert(0, block.header)
            self.code_text.insert(tk.END, block.display_text)
            self.edit_hint_label.config(text="Kliknij header lub kod, aby edytować", fg="#8b949e")
            self.btn_save.config(state=tk.NORMAL, bg="#21262d", fg="#c9d1d9")
        else:
            self.inspector_title.config(text="INSPEKTOR BLOKU (brak wybranego bloku)", fg="#8b949e")
            self.code_text.insert(tk.END, "Wybierz blok z listy lub wpisz jego ID u góry...")
            self.header_entry.config(state=tk.DISABLED)
            self.code_text.config(state=tk.DISABLED)
            self.edit_hint_label.config(text="", fg="#6e7681")
            self.btn_save.config(state=tk.DISABLED, bg="#21262d", fg="#484f58")

    def _on_editor_focus_in(self, event):
        """Subtelne podświetlenie tła pola dopiero po kliknięciu przez użytkownika."""
        if self.selected_edit_block_id is None:
            return
        self.header_entry.config(bg="#0d1117")
        self.edit_hint_label.config(text="Tryb edycji aktywny (Ctrl+S lub Save)", fg="#3fb950")

    def _on_editor_modified(self, event):
        """Wyróżnia przycisk Save na zielono, gdy wprowadzono zmianę w tekście."""
        if self.selected_edit_block_id is None:
            return
        self.btn_save.config(bg="#238636", fg="#ffffff", text="💾 Save*")

    def save_block_changes(self):
        """Zapisuje zmodyfikowany header i display_text bezpośrednio w GraphBlockDTO."""
        if self.selected_edit_block_id is None:
            return

        block = self.blocks_by_id[self.selected_edit_block_id]
        new_header = self.header_entry.get()
        # Pobieramy tekst bez końcowego znaku nowej linii dodawanego przez widget Text
        new_display_text = self.code_text.get("1.0", "end-1c")

        block.header = new_header
        block.display_text = new_display_text

        # Odświeżamy listę kroków, graf oraz wygląd przycisku Save
        self._populate_trace_list()
        if 0 <= self.current_step_idx < len(self.execution_trace):
            self.trace_listbox.selection_set(self.current_step_idx)

        self.btn_save.config(bg="#21262d", fg="#3fb950", text="✔ Saved")
        self.edit_hint_label.config(text=f"Zapisano zmiany w bloku ID: {block.id}", fg="#3fb950")
        self.status_var.set(f"Zaktualizowano blok ID: {block.id} (gotowe do zwrócenia).")

        # Zdejmujemy fokus z pola edycji, aby wróciło do dyskretnego wyglądu
        self.canvas.focus_set()
        self.header_entry.config(bg="#161b22")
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

    def _build_graphviz_dot(self) -> graphviz.Digraph:
        dot = graphviz.Digraph(format="png")
        dot.attr(bgcolor="#0d1117", rankdir="TB", splines="true", nodesep="0.45", ranksep="0.55")
        # Lekki border-radius na blokach: style="filled,rounded"
        dot.attr(
            "node",
            shape="box",
            style="filled,rounded",
            fontname="Consolas",
            fontsize="10",
            margin="0.20,0.14"
        )
        dot.attr("edge", fontname="Consolas", fontsize="9", penwidth="1.5")

        visited_blocks, visited_edges, active_block_id = self._get_visited_state()

        for block in self.func_graph.blocks:
            node_name = str(block.id)
            escaped_text = block.display_text.replace("\\", "\\\\").replace('"', '\\"')
            lines = [line for line in escaped_text.splitlines()]
            body = "\\l".join(lines) + "\\l" if lines else ""

            is_visited = block.id in visited_blocks
            is_active = block.id == active_block_id

            # Jeśli użytkownik ustawił własny header, wyświetlamy go; w przeciwnym razie status symulacji
            if block.header.strip():
                header_str = block.header.strip()
            else:
                header_str = ""

            label = f"[ID: {block.id}] {header_str}\\l{body}"

            if is_active and is_visited:
                dot.node(
                    node_name, label=label,
                    fillcolor="#1b5e20", color="#ff2a2a", fontcolor="#ffffff", penwidth="3.5"
                )
            elif is_active and not is_visited:
                # Niewykonany pozostaje SZARY nawet po podświetleniu
                dot.node(
                    node_name, label=label,
                    fillcolor="#161b22", color="#ff2a2a", fontcolor="#8b949e", penwidth="3.5"
                )
            elif is_visited:
                dot.node(
                    node_name, label=label,
                    fillcolor="#132e1b", color="#2ea043", fontcolor="#f0f6fc", penwidth="2.0"
                )
            else:
                dot.node(
                    node_name, label=label,
                    fillcolor="#161b22", color="#484f58", fontcolor="#8b949e", penwidth="1.2"
                )

        for edge in self.func_graph.edges:
            src, dst, etype = str(edge.source_id), str(edge.target_id), edge.edge_type
            is_edge_visited = (edge.source_id, edge.target_id) in visited_edges

            if is_edge_visited:
                penw = "2.4"
                style = "solid"
                if etype == "true":
                    dot.edge(src, dst, label=" true", color="#3fb950", fontcolor="#3fb950", penwidth=penw, style=style)
                elif etype == "false":
                    dot.edge(src, dst, label=" false", color="#f85149", fontcolor="#f85149", penwidth=penw, style=style)
                elif etype == "unconditional":
                    dot.edge(src, dst, label=" jump", color="#58a6ff", fontcolor="#58a6ff", penwidth=penw, style=style)
                else:
                    dot.edge(src, dst, color="#3fb950", penwidth=penw, style=style)
            else:
                lbl = f" {etype}" if etype in ("true", "false") else ""
                dot.edge(src, dst, label=lbl, color="#484f58", fontcolor="#6e7681", penwidth="1.2", style="dashed")

        return dot

    def render_and_display(self):
        dot = self._build_graphviz_dot()
        png_bytes = dot.pipe(format="png")
        self.original_image = Image.open(io.BytesIO(png_bytes))
        self._update_canvas_image()

    def _update_canvas_image(self):
        if not self.original_image:
            return
        w, h = self.original_image.size
        new_w, new_h = max(1, int(w * self.zoom_level)), max(1, int(h * self.zoom_level))
        resized = self.original_image.resize((new_w, new_h), Image.Resampling.LANCZOS)
        self.tk_image = ImageTk.PhotoImage(resized)

        self.canvas.delete("all")
        self.canvas.create_image(20, 20, anchor=tk.NW, image=self.tk_image)
        self.canvas.config(scrollregion=(0, 0, new_w + 40, new_h + 40))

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
            self.btn_play.config(text="▶ AUTO-START", bg="#2ea043")
            if self.play_after_id:
                self.root.after_cancel(self.play_after_id)
        else:
            if not self.execution_trace:
                return
            if self.current_step_idx >= len(self.execution_trace) - 1:
                self.current_step_idx = -1
                self.render_and_display()

            self.is_playing = True
            self.btn_play.config(text="⏸ PAUZA", bg="#d29922")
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
        self.status_var.set(f"Wybrano blok ID: {target_id} [{stan}] — kliknij pole po prawej, aby edytować.")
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
        """Zamyka okno i zwraca zaktualizowany obiekt FunctionGraphDTO."""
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


# --- GŁÓWNA FUNKCJA DO INTEGRACJI Z PROJEKTEM ---
def otworz_okno_grafu(
    func_graph: FunctionGraphDTO,
    execution_trace: list[int] | None = None
) -> FunctionGraphDTO:
    """
    Otwiera okno podglądu i edycji grafu.
    Po zapisaniu zmian i zamknięciu okna zwraca kompletny obiekt FunctionGraphDTO
    ze wszystkimi blokami (zmodyfikowane + niezmienione) oraz krawędziami.
    """
    root = tk.Tk()
    app = CFGViewerApp(root, func_graph, execution_trace)
    root.mainloop()
    return app.func_graph


# --- PRZYKŁAD UŻYCIA I WERYFIKACJI ZWRACANYCH DANYCH ---
if __name__ == "__main__":
    test_blocks = [
        GraphBlockDTO(id=0, header="", display_text="push(r12);\npush(rbp);\npush(rbx);\nebx = 0;"),
        GraphBlockDTO(id=1, header="", display_text="if ((bl & 1) == 0)"),
        GraphBlockDTO(id=2, header="", display_text="/* (pusty blok) */"),
        GraphBlockDTO(id=3, header="", display_text="/* (pusty blok - martwy kod) */\nmov eax, 0xdeadbeef;"),
        GraphBlockDTO(id=4, header="", display_text='rax = std::__ostream_insert(rbp, "Iteration: ", 0xb);\nr12d = rbx + 1;\nif (r12d == 2)'),
        GraphBlockDTO(id=5, header="", display_text="ebx = r12d;"),
        GraphBlockDTO(id=6, header="", display_text='std::__ostream_insert(rbp, "Hello, World!", 0xd);\nrbx = pop();\nreturn 0;'),
    ]

    test_edges = [
        GraphEdgeDTO(source_id=0, target_id=1, edge_type="fallthrough"),
        GraphEdgeDTO(source_id=1, target_id=2, edge_type="true"),
        GraphEdgeDTO(source_id=1, target_id=3, edge_type="false"),
        GraphEdgeDTO(source_id=2, target_id=4, edge_type="fallthrough"),
        GraphEdgeDTO(source_id=3, target_id=4, edge_type="unconditional"),
        GraphEdgeDTO(source_id=4, target_id=5, edge_type="false"),
        GraphEdgeDTO(source_id=5, target_id=1, edge_type="unconditional"),
        GraphEdgeDTO(source_id=4, target_id=6, edge_type="true"),
    ]

    sample_graph = FunctionGraphDTO(func_id=1, name="main", blocks=test_blocks, edges=test_edges)
    przebieg = [0, 1, 2, 4, 5, 1, 2, 4, 6]

    # Wywołanie zwraca gotowy FunctionGraphDTO ze wszystkimi blokami (po edycji)
    zmodyfikowany_graf = otworz_okno_grafu(sample_graph, execution_trace=przebieg)

    print("=== ZWRÓCONY OBIEKT DO KOMPILACJI ===")
    for b in zmodyfikowany_graf.blocks:
        print(f"ID {b.id} | header='{b.header}' | text={b.display_text!r}")