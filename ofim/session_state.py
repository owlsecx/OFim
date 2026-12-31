from __future__ import annotations

from typing import Optional

# ═══════════════════════════════════════════════════════════════
# SESSION STATE
# ═══════════════════════════════════════════════════════════════
# _KEY_OVERRIDE is set by --key-file at runtime (in the CLI) and read
# by the HMAC key path resolver, so it is accessed qualified to see the
# live value across modules.

_KEY_OVERRIDE: Optional[str] = None   # set by --key-file
