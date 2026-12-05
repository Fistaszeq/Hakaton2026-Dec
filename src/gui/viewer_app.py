import copy
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Callable, TYPE_CHECKING
from PIL import Image, ImageTk

from .models import FunctionGraphDTO, GraphBlockDTO
from . import theme
from .graph_renderer import CFGGraphRenderer
from .floating_picker import DraggableFunctionPicker

if TYPE_CHECKING:
    from src.engine.ptrace_engine import CrashDiagnosis

DISPLAY_REGS = [
    ("rip", "rax", "rbx"),
    ("rcx", "rdx", "rsi"),
    ("rdi", "rbp", "rsp"),
    ("r8", "r9", "r10"),
]

EMPTY_INSPECTOR_HINT = "# Wpisz patch (np. asm @0x112b: mov rax, 0x7fffffffbcb0 lub hex @0x112b: 90 90)"


class CFGViewerApp:
    def __init__(
        self,
        root: tk.Tk,
        func_graph: FunctionGraphDTO,
        available_functions: list[FunctionGraphDTO] | None = None,
        initial_binary_path: str = "",
        initial_delay_ms: int = 80,
        on_toggle_pause: Callable[[bool], None] | None = None,
        on_step_back: Callable[[], None] | None = None,
        on_restart: Callable[[], None] | None = None,
        on_function_selected: Callable[[FunctionGraphDTO], None] | None = None,
        on_block_saved: Callable[[int, str], None] | None = None,
        on_register_edited: Callable[[str, str], None] | None = None,
        on_open_binary: Callable[[str], None] | None = None,
        on_timebase_changed: Callable[[float], None] | None = None,
    ):
        self.root = root
        self.func_graph: FunctionGraphDTO = copy.deepcopy(func_graph)
        self.blocks_by_id: dict[int, GraphBlockDTO] = {b.id: b for b in self.func_graph.blocks}
        self.renderer = CFGGraphRenderer()
        self.current_binary_path: str = initial_binary_path

        if available_functions and len(available_functions) > 0:
            self.available_functions = available_functions
        else:
            self.available_functions = [self.func_graph] + theme.create_default_functions()

        self.on_toggle_pause = on_toggle_pause
        self.on_step_back = on_step_back
        self.on_restart = on_restart
        self.on_function_selected = on_function_selected
        self.on_block_saved = on_block_saved
        self.on_register_edited = on_register_edited
        self.on_open_binary = on_open_binary
        self.on_timebase_changed = on_timebase_changed

        self.is_paused: bool = False
        self.execution_trace: list[int] = []
        self.current_step_idx: int = -1
        self.manual_highlight_id: int | None = None
        self.selected_edit_block_id: int | None = None
        self._render_scheduled: bool = False

        self.zoom_level: float = 1.0
        self.original_image: Image.Image | None = None
        self.tk_image: ImageTk.PhotoImage | None = None

        self._update_window_title()
        self.root.geometry("1580x960")
        self.root.configure(bg=theme.BG_DARK)
        self.root.protocol("WM_DELETE_WINDOW", self._finish_and_return)

        self._build_ui(initial_delay_ms)
        self._load_block_into_inspector(None)
        self.render_and_display()

    def _update_window_title(self) -> None:
        bin_label = f" [{os.path.basename(self.current_binary_path)}]" if self.current_binary_path else ""
        self.root.title(
            f"CFG Live Debugger{bin_label} — {self.func_graph.name} (ID: 0x{self.func_graph.func_id:x})"
        )

    # --- PUBLICZNE API WYWOŁYWANE PRZEZ SILNIK W TLE ---

    def set_status(self, text: str) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.set_status, text)
            return
        self.status_var.set(text)

    def set_available_functions(
        self,
        functions: list[FunctionGraphDTO],
        active_graph: FunctionGraphDTO,
        binary_path: str = "",
    ) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.set_available_functions, functions, active_graph, binary_path)
            return

        if binary_path:
            self.current_binary_path = binary_path
            self.bin_name_var.set(os.path.basename(binary_path))

        self.available_functions = functions if functions else [active_graph]

        menu = self.func_menu["menu"]
        menu.delete(0, "end")
        for fn_dto in self.available_functions:
            menu.add_command(
                label=fn_dto.name,
                command=lambda name=fn_dto.name: self._select_func_from_menu(name),
            )

        if hasattr(self, "function_picker"):
            self.function_picker.available_functions = self.available_functions

        self.set_function_graph(active_graph, reset_trace=True)

    def _select_func_from_menu(self, selected_name: str) -> None:
        self.func_var.set(selected_name)
        self._on_func_dropdown_change(selected_name)

    def update_cpu_state(
        self,
        insn_text: str,
        registers: dict[str, int],
        is_crash: bool = False,
        diagnosis: "CrashDiagnosis | None" = None,
        writable_regions: list[str] | None = None,
        valid_targets: list[tuple[str, int]] | None = None,
    ) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(
                0,
                self.update_cpu_state,
                insn_text,
                registers,
                is_crash,
                diagnosis,
                writable_regions,
                valid_targets,
            )
            return

        self.current_insn_var.set(insn_text or "-")
        self.current_insn_label.config(
            fg=theme.RED_FALSE if is_crash else theme.GREEN_ACCENT
        )

        # Panel diagnozy błędu z jądra i dekodera CPU
        if is_crash and diagnosis is not None:
            self.diag_box.config(highlightbackground=theme.RED_FALSE)
            self.diag_title_label.config(
                text=f"DIAGNOZA AWARII — {diagnosis.signal_name}",
                fg=theme.RED_FALSE,
            )
            diag_lines = [
                f"Przyczyna : {diagnosis.reason_title}",
                f"Operacja  : {diagnosis.operation}",
                f"Pamięć    : {diagnosis.vma_info}",
                f"Analiza   : {diagnosis.suspect_operands}",
                *diagnosis.repair_hints,
            ]
            self.diag_var.set("\n".join(diag_lines))
        else:
            self.diag_box.config(highlightbackground="#30363d")
            self.diag_title_label.config(
                text="DIAGNOZA STANU CPU / JĄDRA:",
                fg=theme.TEXT_SECONDARY,
            )
            self.diag_var.set("Brak błędów — proces wykonuje się poprawnie.")

        # Mapa legalnych stron pamięci do zapisu (/proc/pid/maps rw-) w polu z możliwością zaznaczania
        if writable_regions:
            display_lines = list(writable_regions[:5])
            if valid_targets:
                targets_str = " | ".join(f"{lbl}: 0x{addr:x}" for lbl, addr in valid_targets[:3])
                display_lines.append(f"Wolne cele rw-: {targets_str}")
                self.free_addr_var.set(f"0x{valid_targets[0][1]:x}")
            self._set_memmap_text("\n".join(display_lines))

        if registers:
            lines = []
            for row in DISPLAY_REGS:
                parts = [f"{r.upper():<3}: 0x{registers.get(r, 0):012x}" for r in row]
                lines.append("  ".join(parts))
            self.regs_var.set("\n".join(lines))

    def _set_memmap_text(self, content: str) -> None:
        self.memmap_text.config(state=tk.NORMAL)
        self.memmap_text.delete("1.0", tk.END)
        self.memmap_text.insert("1.0", content)
        self.memmap_text.config(state=tk.DISABLED)

    def set_paused_state(self, paused: bool) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.set_paused_state, paused)
            return

        self.is_paused = paused
        if paused:
            self.btn_pause.config(text="▶ WZNÓW", bg=theme.GREEN_PRIMARY)
            self.btn_step_back.config(state=tk.NORMAL, fg=theme.TEXT_WHITE)
        else:
            self.btn_pause.config(text="⏸ PAUZA", bg=theme.AMBER_PAUSE)
            self.btn_step_back.config(state=tk.DISABLED, fg=theme.GRAY_MUTED)

    def execute_block(self, block_id: int) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.execute_block, block_id)
            return

        if block_id not in self.blocks_by_id:
            return

        self.manual_highlight_id = None
        self.execution_trace.append(block_id)
        self.current_step_idx = len(self.execution_trace) - 1

        self._append_trace_item(len(self.execution_trace), block_id)
        self.trace_listbox.selection_clear(0, tk.END)
        self.trace_listbox.selection_set(self.current_step_idx)
        self.trace_listbox.see(self.current_step_idx)

        self._load_block_into_inspector(block_id)
        self.render_and_display()

    def undo_last_block(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.undo_last_block)
            return

        if not self.execution_trace:
            return

        self.execution_trace.pop()
        self.trace_listbox.delete(tk.END)
        self.manual_highlight_id = None

        if not self.execution_trace:
            self.current_step_idx = -1
            self._load_block_into_inspector(None)
        else:
            self.current_step_idx = len(self.execution_trace) - 1
            active_id = self.execution_trace[self.current_step_idx]
            self.trace_listbox.selection_clear(0, tk.END)
            self.trace_listbox.selection_set(self.current_step_idx)
            self.trace_listbox.see(self.current_step_idx)
            self._load_block_into_inspector(active_id)

        self.render_and_display()

    def reset_execution(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.reset_execution)
            return

        self.manual_highlight_id = None
        self.execution_trace.clear()
        self.current_step_idx = -1
        self.id_entry.delete(0, tk.END)
        self.trace_listbox.delete(0, tk.END)
        self._load_block_into_inspector(None)
        self.render_and_display()

    def set_function_graph(self, func_graph: FunctionGraphDTO, reset_trace: bool = True) -> None:
        if threading.current_thread() is not threading.main_thread():
            self.root.after(0, self.set_function_graph, func_graph, reset_trace)
            return

        self.func_graph = copy.deepcopy(func_graph)
        self.blocks_by_id = {b.id: b for b in self.func_graph.blocks}
        self._update_window_title()
        self.func_var.set(self.func_graph.name)

        if reset_trace:
            self.reset_execution()
        else:
            self.render_and_display()

    # --- UI ---

    def _build_ui(self, initial_delay_ms: int):
        toolbar = tk.Frame(
            self.root, bg=theme.BG_PANEL, pady=8, padx=12,
            highlightbackground=theme.GREEN_BRIGHT, highlightthickness=1
        )
        toolbar.pack(side=tk.TOP, fill=tk.X)

        tk.Button(
            toolbar, text="📂 Binarka", command=self._handle_open_binary,
            bg=theme.BLUE_BTN, fg=theme.TEXT_WHITE, activebackground="#388bfd",
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=(0, 6))

        initial_name = os.path.basename(self.current_binary_path) if self.current_binary_path else "brak"
        self.bin_name_var = tk.StringVar(value=initial_name)
        tk.Label(
            toolbar, textvariable=self.bin_name_var,
            bg=theme.BG_DARK, fg=theme.TEXT_LIGHT, font=(theme.FONT_MONO, 9, "bold"),
            padx=8, pady=4, highlightthickness=1, highlightbackground="#30363d"
        ).pack(side=tk.LEFT, padx=(0, 12))

        tk.Label(
            toolbar,
            text="Funkcja:",
            bg=theme.BG_PANEL, fg=theme.TEXT_WHITE, font=(theme.FONT_MONO, 10, "bold")
        ).pack(side=tk.LEFT, padx=(0, 4))

        self.func_var = tk.StringVar(value=self.func_graph.name)
        func_names = [f.name for f in self.available_functions]
        self.func_menu = tk.OptionMenu(
            toolbar,
            self.func_var,
            *func_names,
            command=self._on_func_dropdown_change,
        )
        self.func_menu.config(
            bg=theme.BG_HOVER, fg=theme.GREEN_ACCENT, activebackground="#30363d",
            activeforeground=theme.TEXT_WHITE, font=(theme.FONT_MONO, 10, "bold"),
            relief=tk.FLAT, highlightthickness=1, highlightbackground=theme.GREEN_BRIGHT,
            cursor="hand2"
        )
        self.func_menu["menu"].config(
            bg=theme.BG_PANEL, fg=theme.TEXT_LIGHT, font=(theme.FONT_MONO, 10)
        )
        self.func_menu.pack(side=tk.LEFT, padx=(0, 12))

        self.btn_pause = tk.Button(
            toolbar, text="⏸ PAUZA", command=self._handle_pause_toggle,
            bg=theme.AMBER_PAUSE, fg=theme.TEXT_WHITE, activebackground=theme.GREEN_BRIGHT,
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2"
        )
        self.btn_pause.pack(side=tk.LEFT, padx=3)

        self.btn_step_back = tk.Button(
            toolbar, text="◀ Cofnij", command=self._handle_step_back,
            bg=theme.BG_HOVER, fg=theme.GRAY_MUTED, activebackground="#30363d",
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=10, pady=4,
            cursor="hand2", state=tk.DISABLED
        )
        self.btn_step_back.pack(side=tk.LEFT, padx=3)

        tk.Button(
            toolbar, text="↺ Restart", command=self._handle_restart,
            bg=theme.BG_HOVER, fg=theme.TEXT_LIGHT, activebackground="#30363d",
            font=(theme.FONT_MONO, 10), relief=tk.FLAT, padx=9, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=(3, 12))

        timebase_frame = tk.Frame(
            toolbar, bg=theme.BG_DARK, padx=8, pady=2,
            highlightthickness=1, highlightbackground="#30363d"
        )
        timebase_frame.pack(side=tk.LEFT, padx=(0, 12))

        tk.Label(
            timebase_frame, text="Podstawa czasu:",
            bg=theme.BG_DARK, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 9, "bold")
        ).pack(side=tk.LEFT, padx=(0, 4))

        self.timebase_ms_var = tk.IntVar(value=initial_delay_ms)
        self.timebase_label_var = tk.StringVar(value=f"{initial_delay_ms} ms")

        self.timebase_scale = tk.Scale(
            timebase_frame,
            from_=5,
            to=1000,
            resolution=5,
            orient=tk.HORIZONTAL,
            variable=self.timebase_ms_var,
            command=self._handle_timebase_slide,
            showvalue=False,
            length=120,
            sliderlength=14,
            bg=theme.BG_DARK,
            fg=theme.GREEN_ACCENT,
            troughcolor=theme.BG_HOVER,
            activebackground=theme.GREEN_BRIGHT,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self.timebase_scale.pack(side=tk.LEFT, padx=2)

        tk.Label(
            timebase_frame, textvariable=self.timebase_label_var, width=7, anchor="e",
            bg=theme.BG_DARK, fg=theme.GREEN_ACCENT, font=(theme.FONT_MONO, 9, "bold")
        ).pack(side=tk.LEFT, padx=(4, 0))

        tk.Label(
            toolbar,
            text="ID:",
            bg=theme.BG_PANEL, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 10, "bold")
        ).pack(side=tk.LEFT, padx=(0, 4))

        self.id_entry = tk.Entry(
            toolbar, width=9, bg=theme.BG_DARK, fg=theme.GREEN_ACCENT,
            insertbackground=theme.TEXT_WHITE, font=(theme.FONT_MONO, 10, "bold"),
            relief=tk.FLAT, highlightbackground=theme.GREEN_BRIGHT, highlightthickness=1
        )
        self.id_entry.pack(side=tk.LEFT, padx=3)
        self.id_entry.bind("<Return>", lambda event: self.on_highlight())

        tk.Button(
            toolbar, text="Szukaj", command=self.on_highlight,
            bg=theme.BG_HOVER, fg=theme.TEXT_WHITE, activebackground="#30363d",
            font=(theme.FONT_MONO, 9), relief=tk.FLAT, padx=7, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=2)

        tk.Button(
            toolbar, text="✔ Zamknij", command=self._finish_and_return,
            bg=theme.BG_HOVER, fg=theme.RED_FALSE, activebackground="#30363d",
            font=(theme.FONT_MONO, 10, "bold"), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.RIGHT, padx=4)

        main_paned = tk.PanedWindow(
            self.root, orient=tk.HORIZONTAL, bg="#30363d",
            sashwidth=4, sashrelief=tk.FLAT
        )
        main_paned.pack(fill=tk.BOTH, expand=True)

        self.canvas_frame = tk.Frame(main_paned, bg=theme.BG_DARK)
        main_paned.add(self.canvas_frame, width=900)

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

        # --- PRAWY PANEL ---
        side_panel = tk.Frame(main_paned, bg=theme.BG_PANEL, padx=12, pady=8)
        main_paned.add(side_panel, width=620)

        # 1. AKTUALNA INSTRUKCJA POD RIP
        insn_box = tk.Frame(
            side_panel, bg=theme.BG_DARK, padx=8, pady=4,
            highlightthickness=1, highlightbackground=theme.GREEN_BRIGHT
        )
        insn_box.pack(fill=tk.X, pady=(0, 5))

        tk.Label(
            insn_box, text="AKTUALNA INSTRUKCJA (RIP):",
            bg=theme.BG_DARK, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 8, "bold"), anchor="w"
        ).pack(fill=tk.X)

        self.current_insn_var = tk.StringVar(value="-")
        self.current_insn_label = tk.Label(
            insn_box, textvariable=self.current_insn_var,
            bg=theme.BG_DARK, fg=theme.GREEN_ACCENT, font=(theme.FONT_MONO, 10, "bold"), anchor="w"
        )
        self.current_insn_label.pack(fill=tk.X)

        # 2. DIAGNOZA BŁĘDU (ANALIZA SYGNAŁU JĄDRA + VMA + OPERANDÓW)
        self.diag_box = tk.Frame(
            side_panel, bg=theme.BG_DARK, padx=8, pady=5,
            highlightthickness=1, highlightbackground="#30363d"
        )
        self.diag_box.pack(fill=tk.X, pady=(0, 5))

        self.diag_title_label = tk.Label(
            self.diag_box, text="DIAGNOZA STANU CPU / JĄDRA:",
            bg=theme.BG_DARK, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 8, "bold"), anchor="w"
        )
        self.diag_title_label.pack(fill=tk.X)

        self.diag_var = tk.StringVar(value="Brak błędów — proces wykonuje się poprawnie.")
        tk.Label(
            self.diag_box, textvariable=self.diag_var,
            bg=theme.BG_DARK, fg=theme.TEXT_LIGHT, font=(theme.FONT_MONO, 8),
            justify=tk.LEFT, anchor="w", wraplength=580
        ).pack(fill=tk.X)

        # 3. PODGLĄD REJESTRÓW CPU
        regs_box = tk.Frame(
            side_panel, bg=theme.BG_DARK, padx=8, pady=4,
            highlightthickness=1, highlightbackground="#30363d"
        )
        regs_box.pack(fill=tk.X, pady=(0, 5))

        self.regs_var = tk.StringVar(value="Oczekiwanie na dane rejestrów...")
        tk.Label(
            regs_box, textvariable=self.regs_var,
            bg=theme.BG_DARK, fg=theme.TEXT_CODE, font=(theme.FONT_MONO, 8),
            justify=tk.LEFT, anchor="w"
        ).pack(fill=tk.X)

        # 4. MAPA LEGALNEJ PAMIĘCI DO ZAPISU (/proc/pid/maps rw-) + KOPIOWANIE ADRESU
        memmap_box = tk.Frame(
            side_panel, bg=theme.BG_DARK, padx=8, pady=4,
            highlightthickness=1, highlightbackground="#30363d"
        )
        memmap_box.pack(fill=tk.X, pady=(0, 5))

        tk.Label(
            memmap_box, text="LEGALNE SEGMENTY PAMIĘCI DO ZAPISU (/proc/pid/maps rw-) [zaznacz i Ctrl+C]:",
            bg=theme.BG_DARK, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 8, "bold"), anchor="w"
        ).pack(fill=tk.X)

        self.memmap_text = tk.Text(
            memmap_box, height=4,
            bg=theme.BG_DARK, fg=theme.BLUE_BTN, font=(theme.FONT_MONO, 8),
            relief=tk.FLAT, highlightthickness=0, wrap=tk.NONE, cursor="xterm"
        )
        self.memmap_text.pack(fill=tk.X, pady=(2, 4))
        self.memmap_text.insert("1.0", "Oczekiwanie na mapę pamięci procesu...")
        self.memmap_text.config(state=tk.DISABLED)
        self.memmap_text.bind("<Button-1>", lambda e: self.memmap_text.focus_set())

        copy_row = tk.Frame(memmap_box, bg=theme.BG_DARK)
        copy_row.pack(fill=tk.X)

        tk.Label(
            copy_row, text="Wolny adres rw-:",
            bg=theme.BG_DARK, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 8, "bold")
        ).pack(side=tk.LEFT, padx=(0, 6))

        self.free_addr_var = tk.StringVar(value="-")
        self.free_addr_entry = tk.Entry(
            copy_row, textvariable=self.free_addr_var, width=20,
            bg=theme.BG_PANEL, fg=theme.GREEN_ACCENT,
            readonlybackground=theme.BG_PANEL, font=(theme.FONT_MONO, 9, "bold"),
            relief=tk.FLAT, highlightthickness=1, highlightbackground="#30363d",
            state="readonly"
        )
        self.free_addr_entry.pack(side=tk.LEFT, ipady=2)

        tk.Button(
            copy_row, text="📋 Kopiuj adres", command=self._copy_free_address,
            bg=theme.BG_HOVER, fg=theme.TEXT_WHITE, activebackground=theme.GREEN_BRIGHT,
            font=(theme.FONT_MONO, 8, "bold"), relief=tk.FLAT, padx=10, pady=2, cursor="hand2"
        ).pack(side=tk.LEFT, padx=(6, 0))

        # 5. EDYCJA REJESTRU
        reg_bar = tk.Frame(side_panel, bg=theme.BG_PANEL, pady=2)
        reg_bar.pack(fill=tk.X, pady=(0, 5))

        tk.Label(
            reg_bar, text="Modyfikacja rejestru (np. rax=rsp-0x10, ecx=1, rax=0x7fffffffbcb0):",
            bg=theme.BG_PANEL, fg=theme.GREEN_ACCENT, font=(theme.FONT_MONO, 8, "bold")
        ).pack(anchor="w")

        reg_input_row = tk.Frame(reg_bar, bg=theme.BG_PANEL)
        reg_input_row.pack(fill=tk.X, pady=(2, 0))

        self.reg_entry = tk.Entry(
            reg_input_row, bg=theme.BG_DARK, fg=theme.GREEN_ACCENT,
            insertbackground=theme.TEXT_WHITE, font=(theme.FONT_MONO, 9, "bold"),
            relief=tk.FLAT, highlightthickness=1, highlightbackground=theme.GREEN_BRIGHT
        )
        self.reg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=3)
        self.reg_entry.bind("<Return>", lambda e: self._handle_register_apply())

        tk.Button(
            reg_input_row, text="Ustaw rejestr", command=self._handle_register_apply,
            bg=theme.GREEN_PRIMARY, fg=theme.TEXT_WHITE, font=(theme.FONT_MONO, 9, "bold"),
            relief=tk.FLAT, padx=10, pady=3, cursor="hand2"
        ).pack(side=tk.LEFT, padx=(6, 0))

        # 6. HISTORIA BLOKÓW
        tk.Label(
            side_panel, text="WYKONANE BLOKI:",
            bg=theme.BG_PANEL, fg=theme.GREEN_ACCENT, font=(theme.FONT_MONO, 9, "bold"), anchor="w"
        ).pack(fill=tk.X, pady=(0, 2))

        list_frame = tk.Frame(side_panel, bg=theme.BG_DARK)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 5))

        list_scroll = tk.Scrollbar(list_frame, orient=tk.VERTICAL)
        self.trace_listbox = tk.Listbox(
            list_frame,
            height=3,
            bg=theme.BG_DARK, fg=theme.TEXT_LIGHT,
            selectbackground=theme.GREEN_PRIMARY, selectforeground=theme.TEXT_WHITE,
            font=(theme.FONT_MONO, 9), relief=tk.FLAT,
            highlightbackground="#30363d", highlightthickness=1,
            yscrollcommand=list_scroll.set
        )
        list_scroll.config(command=self.trace_listbox.yview)
        list_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.trace_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.trace_listbox.bind("<<ListboxSelect>>", self._on_trace_select)

        # 7. INSPEKTOR BLOKU (ZAWSZE ODBLOKOWANY DO WPISYWANIA)
        edit_header_bar = tk.Frame(side_panel, bg=theme.BG_PANEL)
        edit_header_bar.pack(fill=tk.X, pady=(0, 2))

        self.inspector_title = tk.Label(
            edit_header_bar, text="INSPEKTOR BLOKU:",
            bg=theme.BG_PANEL, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 9, "bold"), anchor="w"
        )
        self.inspector_title.pack(side=tk.LEFT)

        self.header_entry = tk.Entry(
            side_panel,
            bg=theme.BG_PANEL, fg=theme.TEXT_LIGHT,
            insertbackground=theme.GREEN_ACCENT,
            font=(theme.FONT_MONO, 9, "bold"),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=theme.BG_PANEL,
            highlightcolor=theme.GREEN_BRIGHT,
            cursor="xterm"
        )
        self.header_entry.pack(fill=tk.X, pady=(0, 3), ipady=2)
        self.header_entry.bind("<FocusIn>", self._on_editor_focus_in)
        self.header_entry.bind("<KeyRelease>", self._on_editor_modified)

        tk.Label(
            side_panel, text="Kod / Patch (np. nop, hex @0x112b: 90 90, asm @0x112b: mov rax, 0x7fffffffbcb0):",
            bg=theme.BG_PANEL, fg=theme.GRAY_MUTED, font=(theme.FONT_MONO, 8), anchor="w"
        ).pack(fill=tk.X)

        self.code_text = tk.Text(
            side_panel, height=5,
            bg=theme.BG_DARK, fg=theme.TEXT_CODE,
            insertbackground=theme.GREEN_ACCENT,
            font=(theme.FONT_MONO, 9),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=theme.BG_HOVER,
            highlightcolor=theme.GREEN_BRIGHT,
            padx=8, pady=5,
            cursor="xterm"
        )
        self.code_text.pack(fill=tk.X)
        self.code_text.bind("<Button-1>", self._on_code_click)
        self.code_text.bind("<FocusIn>", self._on_editor_focus_in)
        self.code_text.bind("<KeyRelease>", self._on_editor_modified)
        self.code_text.bind("<Control-s>", lambda e: self.save_block_changes())

        save_bar = tk.Frame(side_panel, bg=theme.BG_PANEL, pady=4)
        save_bar.pack(fill=tk.X)

        self.edit_hint_label = tk.Label(
            save_bar, text="Pauza -> edytuj blok/rejestr -> Save -> Wznów",
            bg=theme.BG_PANEL, fg=theme.GRAY_MUTED, font=(theme.FONT_MONO, 8)
        )
        self.edit_hint_label.pack(side=tk.LEFT)

        self.btn_save = tk.Button(
            save_bar,
            text="💾 Save",
            command=self.save_block_changes,
            bg=theme.BG_HOVER,
            fg=theme.TEXT_LIGHT,
            activebackground=theme.GREEN_BRIGHT,
            activeforeground=theme.TEXT_WHITE,
            font=(theme.FONT_MONO, 9, "bold"),
            relief=tk.FLAT,
            padx=12,
            pady=3,
            cursor="hand2",
            state=tk.NORMAL
        )
        self.btn_save.pack(side=tk.RIGHT)

        self.status_var = tk.StringVar(value="Uruchamianie programu w tle...")
        tk.Label(
            self.root, textvariable=self.status_var,
            bg=theme.BG_PANEL, fg=theme.TEXT_SECONDARY, font=(theme.FONT_MONO, 9), anchor="w", padx=10, pady=4
        ).pack(side=tk.BOTTOM, fill=tk.X)

    # --- HANDLERY ---

    def _copy_free_address(self) -> None:
        addr = self.free_addr_var.get().strip()
        if not addr or addr == "-":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(addr)
        self.root.update()
        self.set_status(f"Skopiowano wolny adres pamięci do schowka: {addr}")

    def _handle_open_binary(self) -> None:
        start_dir = os.path.dirname(self.current_binary_path) if self.current_binary_path else os.getcwd()
        chosen_path = filedialog.askopenfilename(
            parent=self.root,
            title="Wybierz plik wykonywalny (ELF)",
            initialdir=start_dir,
            filetypes=[("Pliki wykonywalne / ELF", "*.out *"), ("Wszystkie pliki", "*.*")],
        )
        if chosen_path and self.on_open_binary is not None:
            self.on_open_binary(chosen_path)

    def _handle_timebase_slide(self, raw_val: str) -> None:
        ms = int(float(raw_val))
        self.timebase_label_var.set(f"{ms} ms")
        if self.on_timebase_changed is not None:
            self.on_timebase_changed(ms / 1000.0)

    def _handle_pause_toggle(self) -> None:
        target_paused = not self.is_paused
        self.set_paused_state(target_paused)
        if self.on_toggle_pause is not None:
            self.on_toggle_pause(target_paused)

    def _handle_step_back(self) -> None:
        if not self.is_paused:
            self._handle_pause_toggle()
        if self.on_step_back is not None:
            self.on_step_back()

    def _handle_restart(self) -> None:
        if self.on_restart is not None:
            self.on_restart()

    def _handle_register_apply(self) -> None:
        raw = self.reg_entry.get().strip()
        if "=" not in raw:
            messagebox.showwarning("Błędny format", "Wpisz rejestr w formacie: nazwa=wartość (np. rax=0x7fffffffbcb0)")
            return
        reg_name, expr = [x.strip() for x in raw.split("=", 1)]
        if self.on_register_edited is not None:
            self.on_register_edited(reg_name, expr)

    def _on_func_dropdown_change(self, selected_name: str) -> None:
        chosen = next((f for f in self.available_functions if f.name == selected_name), None)
        if chosen is None:
            return
        self.set_function_graph(chosen, reset_trace=True)
        if self.on_function_selected is not None:
            self.on_function_selected(chosen)

    def insert_function_into_selected_block(self, func_dto: FunctionGraphDTO):
        if self.selected_edit_block_id is None:
            messagebox.showinfo(
                "Wybierz blok",
                "Najpierw zatrzymaj program i wybierz blok, do którego chcesz wstawić funkcję."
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

    def _format_trace_line(self, step_num: int, block_id: int) -> str:
        block = self.blocks_by_id[block_id]
        first_line = block.display_text.splitlines()[0] if block.display_text else ""
        if len(first_line) > 36:
            first_line = first_line[:33] + "..."
        return f"#{step_num:02d} -> [0x{block_id:x}] {first_line}"

    def _append_trace_item(self, step_num: int, block_id: int):
        self.trace_listbox.insert(tk.END, self._format_trace_line(step_num, block_id))

    def _rebuild_trace_list(self):
        self.trace_listbox.delete(0, tk.END)
        for step_num, block_id in enumerate(self.execution_trace, start=1):
            self._append_trace_item(step_num, block_id)

    def _load_block_into_inspector(self, block_id: int | None):
        self.selected_edit_block_id = block_id
        self.function_picker.set_target_block(block_id)

        self.header_entry.config(state=tk.NORMAL, bg=theme.BG_PANEL)
        self.code_text.config(state=tk.NORMAL, bg=theme.BG_DARK)
        self.btn_save.config(state=tk.NORMAL, bg=theme.BG_HOVER, fg=theme.TEXT_LIGHT, text="💾 Save")

        self.header_entry.delete(0, tk.END)
        self.code_text.delete("1.0", tk.END)

        if block_id is not None and block_id in self.blocks_by_id:
            block = self.blocks_by_id[block_id]
            self.inspector_title.config(
                text=f"BLOK ID: 0x{block.id:x} ({block.id})",
                fg=theme.GREEN_ACCENT
            )
            self.header_entry.insert(0, block.header)
            self.code_text.insert("1.0", block.display_text)
        else:
            self.inspector_title.config(
                text="INSPEKTOR BLOKU (tryb bezpośredniego patcha @0xadres)",
                fg=theme.TEXT_SECONDARY
            )
            self.code_text.insert("1.0", EMPTY_INSPECTOR_HINT)

    def _on_code_click(self, event):
        self.code_text.config(state=tk.NORMAL)
        self.code_text.focus_set()
        if self.code_text.get("1.0", "end-1c").strip() == EMPTY_INSPECTOR_HINT:
            self.code_text.delete("1.0", tk.END)

    def _on_editor_focus_in(self, event):
        self.header_entry.config(state=tk.NORMAL, bg=theme.BG_DARK)
        self.code_text.config(state=tk.NORMAL)
        if self.code_text.get("1.0", "end-1c").strip() == EMPTY_INSPECTOR_HINT:
            self.code_text.delete("1.0", tk.END)
        self.edit_hint_label.config(text="Edycja aktywna (Ctrl+S lub Save)", fg=theme.GREEN_ACCENT)

    def _on_editor_modified(self, event):
        self.btn_save.config(bg=theme.GREEN_PRIMARY, fg=theme.TEXT_WHITE, text="💾 Save*")

    def save_block_changes(self):
        new_code = self.code_text.get("1.0", "end-1c")
        block_id = self.selected_edit_block_id if self.selected_edit_block_id is not None else 0

        if self.selected_edit_block_id is not None and self.selected_edit_block_id in self.blocks_by_id:
            block = self.blocks_by_id[self.selected_edit_block_id]
            block.header = self.header_entry.get()
            block.display_text = new_code

            self._rebuild_trace_list()
            if 0 <= self.current_step_idx < len(self.execution_trace):
                self.trace_listbox.selection_set(self.current_step_idx)

            self.edit_hint_label.config(text=f"Zapisano zmiany w bloku 0x{block.id:x}", fg=theme.GREEN_ACCENT)
            self.render_and_display()
        else:
            self.edit_hint_label.config(text="Wysłano bezpośredni patch do silnika", fg=theme.GREEN_ACCENT)

        self.btn_save.config(bg=theme.BG_HOVER, fg=theme.GREEN_ACCENT, text="✔ Saved")
        self.header_entry.config(bg=theme.BG_PANEL)

        if self.on_block_saved is not None:
            self.on_block_saved(block_id, new_code)

    def _get_visited_state(self):
        if self.current_step_idx < 0 or not self.execution_trace:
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
        if self._render_scheduled:
            return
        self._render_scheduled = True
        self.root.after_idle(self._do_render_and_display)

    def _do_render_and_display(self):
        self._render_scheduled = False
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

    def _on_trace_select(self, event):
        selection = self.trace_listbox.curselection()
        if not selection:
            return
        idx = selection[0]
        if 0 <= idx < len(self.execution_trace):
            self.manual_highlight_id = None
            self.current_step_idx = idx
            block_id = self.execution_trace[idx]
            self._load_block_into_inspector(block_id)
            self.render_and_display()

    def on_highlight(self):
        raw_val = self.id_entry.get().strip()
        try:
            target_id = int(raw_val, 0)
        except ValueError:
            messagebox.showwarning("Błędne ID", "Wpisz poprawny adres/ID bloku (np. 0x1120).")
            return

        if target_id not in self.blocks_by_id:
            messagebox.showinfo(
                "Brak bloku",
                f"Blok o ID 0x{target_id:x} nie istnieje.\n"
                f"Dostępne ID: {[hex(k) for k in sorted(self.blocks_by_id.keys())]}"
            )
            return

        self.manual_highlight_id = target_id
        self._load_block_into_inspector(target_id)
        self.render_and_display()

    def _finish_and_return(self):
        self.root.destroy()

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