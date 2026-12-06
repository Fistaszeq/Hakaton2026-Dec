# CFG Live Debugger

Narzędzie do interaktywnego debugowania 64-bitowych binarek ELF w systemie Linux. Ładuje
kod maszynowy, tworzy graf przepływu sterowania (CFG), uruchamia program przez `ptrace`
i pozwala obserwować instrukcje, rejestry i błędy w trakcie wykonywania.

## Działanie Aplikacji

![video](wyjscie.gif)

## Uruchomienie

Wymagania: Linux x86-64, Python 3.12, Tkinter, kompilator C++ oraz narzędzie `dot`
z pakietu Graphviz.

```bash
git clone https://github.com/Fistaszeq/Hakaton2026-Dec
cd Hakaton2026-Dec

python3 -m venv .venv
source .venv/bin/activate
pip install -e ./


g++ -g -O0 tests/fixtures/code1.cpp -o tests/fixtures/code1.out
binin tests/fixtures/code1.out


```

Alternatywnie binarkę można otworzyć przyciskiem **Binarka** w aplikacji. Domyślna
ścieżka w kodzie nie jest przenośna, dlatego po uruchomieniu bez argumentu najlepiej
podać binarkę z GUI albo ręcznie jako argument:

```bash
./.venv/bin/binin /sciezka/do/binarki
```

Drugi przykład do testu błędu naruszenia pamięci:

```bash
g++ -g -O0 tests/fixtures/code2.cpp -o tests/fixtures/code2.out
./.venv/bin/binin tests/fixtures/code2.out
```

## Główne funkcje

- wybór i przełączanie funkcji programu,
- wyróżnianie aktualnego bloku CFG oraz ścieżek już wykonanych,
- wykonywanie programu instrukcja po instrukcji,
- pauza, restart i cofanie ostatnich kroków,
- kontrola rejestrów CPU,
- podgląd pamięci i segmentów `rw-p`,
- patchowanie bajtów lub instrukcji ASM w pamięci procesu,
- wstawianie wywołania funkcji do bloku,
- diagnoza `SIGSEGV`, `SIGFPE` i innych przerwaczy,
- historia wykonywania, zoom i przesuwanie widoku grafu.

W inspektorze bloku dostępne są przykładowe formaty patchowania:

```text
nop
asm @0x401100: mov rax, 42
hex @0x401100: 90 90 90
hex: 90 90
```

## Jak działa aplikacja

1. `BinaryLoader` używa LIEF i Capstone do odczytu funkcji, instrukcji i bloków.
2. `GraphMapper` zamienia bloki na DTO grafu oraz tworzy krawędzie `true`, `false`,
   `jump` i `fallthrough`.
3. `CFGGraphRenderer` generuje obraz CFG przez Graphviz i wyświetla go w Tkinter.
4. `PtraceEngine` uruchamia proces dziecka, wykonuje instrukcje przez `ptrace` i mapuje
   adresy między blokami statycznymi a rzeczywistym `RIP`.
5. Wątkiem GUI steruje kolejka komend z `src/main.py`; silnik działa w tle i wysyła
   aktualizację stanu, rejestrów i błędów do interfejsu.

## Struktura projektu

| Ścieżka | Odpowiedzialność |
| --- | --- |
| `src/main.py` | punkt wejścia, kolejka komend i współpraca GUI z silnikiem |
| `src/core/binary_loader.py` | parsowanie ELF i budowa funkcji/bloków |
| `src/core/models.py` | model funkcji, instrukcji i bloków |
| `src/app/mapper.py` | mapowanie asm na CFG i pseudo-operacje |
| `src/engine/ptrace_engine.py` | uruchamianie procesu, `ptrace`, rejestry i diagnoza crashy |
| `src/gui/` | Tkinter, Graphviz, panele rejestrów i edytor bloków |
| `tests/fixtures/code1.cpp` | podstawowy przykład wykonywania programu |
| `tests/fixtures/code2.cpp` | przykład naruszenia pamięci i naprawy przez debugger |
| `pyproject.toml` | zależności i komenda `binin` |

## Ograniczenia

- obsługiwane są 64-bitowe procesy x86-64 na Linuxie,
- wymagany jest dostęp `ptrace` do własnego procesu potomnego,
- interfejs wymaga działającego środowiska graficznego,
- projekt nie jest debuggerem wielowątkowym ani wieloplatformowym,
- katalog `tests/fixtures` zawiera obecnie przykładowe źródła, a nie pełny zestaw testów.
