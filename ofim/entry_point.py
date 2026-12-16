from __future__ import annotations

import sys
import traceback

from .cli_non_interactive_mode import _set_no_color, cli_main
from .colour_design_system import C, color
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    if "--no-color" in sys.argv[1:]:
        _set_no_color()
        sys.argv = [a for a in sys.argv if a != "--no-color"]
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
