from .models import FunctionGraphDTO, GraphBlockDTO

# Paleta ciemno-zielono-biała
BG_DARK = "#0d1117"
BG_PANEL = "#161b22"
BG_HEADER_ACTIVE = "#1f2922"
BG_HOVER = "#21262d"

GREEN_PRIMARY = "#238636"
GREEN_BRIGHT = "#2ea043"
GREEN_ACCENT = "#3fb950"
GREEN_VISITED_FILL = "#132e1b"
GREEN_ACTIVE_FILL = "#1b5e20"

RED_HIGHLIGHT = "#ff2a2a"
RED_FALSE = "#f85149"
BLUE_JUMP = "#58a6ff"
BLUE_BTN = "#1f6feb"
AMBER_PAUSE = "#d29922"

GRAY_BORDER = "#484f58"
GRAY_MUTED = "#6e7681"
TEXT_SECONDARY = "#8b949e"
TEXT_LIGHT = "#c9d1d9"
TEXT_WHITE = "#ffffff"
TEXT_CODE = "#f0f6fc"

FONT_MONO = "Consolas"


def create_default_functions() -> list[FunctionGraphDTO]:
    """
    Tworzy podstawowe obiekty FunctionGraphDTO na wypadek, gdyby zespół
    przekazał tylko główną funkcję bez listy pozostałych funkcji z programu.
    """
    return [
        FunctionGraphDTO(
            func_id=2,
            name="log_debug",
            blocks=[
                GraphBlockDTO(
                    id=0,
                    header="entry",
                    display_text='std::cout << "[DEBUG] Checkpoint\\n";\nreturn;'
                )
            ],
            edges=[]
        ),
        FunctionGraphDTO(
            func_id=3,
            name="check_bounds",
            blocks=[
                GraphBlockDTO(
                    id=0,
                    header="entry",
                    display_text="if (rbx < 0 || rbx > 100) return -1;\nreturn 0;"
                )
            ],
            edges=[]
        ),
        FunctionGraphDTO(
            func_id=4,
            name="clear_state",
            blocks=[
                GraphBlockDTO(
                    id=0,
                    header="entry",
                    display_text="eax = 0;\nebx = 0;\nreturn;"
                )
            ],
            edges=[]
        ),
    ]