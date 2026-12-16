from __future__ import annotations

from typing import Dict, List, Tuple

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# SEVERITY MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}

def sev_rank(sev: str) -> int:
    return _SEV_RANK.get((sev or "info").lower(), 0)

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def max_sev(sevs: List[str]) -> str:
    best = "info"
    for s in sevs:
        if sev_rank(s) > sev_rank(best):
            best = s
    return best

CHANGE_TYPES: Dict[str, Tuple[str, str]] = {
    # key: (label, colour)
    "added":       ("ADDED",       C.GREEN),
    "removed":     ("REMOVED",     C.RED),
    "modified":    ("MODIFIED",    C.ORANGE),
    "permissions": ("PERMS",       C.MAGENTA),
    "ownership":   ("OWNER",       C.MAGENTA),
    "type":        ("TYPE",        C.RED),
    "symlink":     ("RETARGET",    C.ORANGE),
    "inode":       ("INODE",       C.YELLOW),
    "metadata":    ("META",        C.BLUE),
    "unreadable":  ("UNREADABLE",  C.DIM),
}

def change_label(kind: str) -> str:
    lbl, clr = CHANGE_TYPES.get(kind, (kind.upper(), C.WHITE))
    return color(f"{lbl:<10}", clr + C.BOLD)
