from __future__ import annotations

from .config import CONFIG_PROBLEMS
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .config import ensure_dirs
from .interactive_modules import module_about, module_accept, module_baselines, module_check, module_demo, module_excludes, module_hash, module_history, module_init, module_key, module_paths, module_posture, module_quick, module_rules, module_settings
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Initialize Baseline", "scan + sign a new snapshot"),
    ("2",  C.GREEN,   "Integrity Check",     "full diff with rule hits"),
    ("3",  C.GREEN,   "Quick Check",         "summary + high/critical only"),
    ("4",  C.CYAN,    "Monitored Paths",     "add / remove / presets"),
    ("5",  C.CYAN,    "Exclusions",          "glob patterns to skip"),
    ("6",  C.CYAN,    "Baselines",           "list, inspect, verify, find, re-sign"),
    ("7",  C.CYAN,    "Accept Changes",      "update baseline after review"),
    ("8",  C.MAGENTA, "Posture Audit",       "SUID, world-writable, caps, orphans"),
    ("9",  C.MAGENTA, "Hash a File",         "all algorithms + compare"),
    ("10", C.MAGENTA, "Change History",      "journal & trend"),
    ("11", C.BLUE,    "Detection Rules",     "rule reference"),
    ("12", C.BLUE,    "Self-Test Demo",      "sandboxed baseline → mutate → diff"),
    ("K",  C.YELLOW,  "HMAC Key",            "status, generate, rotate"),
    ("S",  C.YELLOW,  "Settings",            "algorithm, floor, size cap ..."),
    ("A",  C.YELLOW,  "About",               "version & design"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_init,
    "2":  module_check,
    "3":  module_quick,
    "4":  module_paths,
    "5":  module_excludes,
    "6":  module_baselines,
    "7":  module_accept,
    "8":  module_posture,
    "9":  module_hash,
    "10": module_history,
    "11": module_rules,
    "12": module_demo,
    "K":  module_key,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    ensure_dirs()
    for problem in CONFIG_PROBLEMS:
        warn(problem)
    if CONFIG_PROBLEMS:
        pause()
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except OSError as e:
                err(str(e))
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
