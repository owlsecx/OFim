from __future__ import annotations

from .ui_primitives import warn
from typing import Any, Dict, List, Optional
import json
import os

from .baseline_storage import sig_badge
from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR, _HISTORY_FILE
from .severity_model import _SEV_COLOR, _SEV_RANK, sev_label
from .ui_primitives import err, info, section, table
from .walker import iso_now, iso_to_local

# ═══════════════════════════════════════════════════════════════
# CHANGE HISTORY JOURNAL
# ═══════════════════════════════════════════════════════════════


def history_record(event: str, result: Optional[Dict[str, Any]] = None,
                   **extra: Any) -> None:
    """Append one event to ~/OFim/history.jsonl; says so if that fails."""
    rec: Dict[str, Any] = {"ts": iso_now(), "event": event}
    if result is not None:
        rec.update(
            baseline=result.get("baseline"),
            signature=result.get("signature", {}).get("status"),
            total=len(result.get("changes", [])),
            max_severity=result.get("max_severity"),
            counts={k: v for k, v in result.get("counts", {}).items() if v},
            severity=result.get("severity_counts", {}),
            top=[{"path": c["path"], "kind": c["kind"], "severity": c["severity"]}
                 for c in result.get("changes", [])[:25]],
        )
    rec.update(extra)
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_HISTORY_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, default=str) + "\n")
        try:
            os.chmod(_HISTORY_FILE, 0o600)
        except OSError:
            pass
        history_trim(int(CONFIG.get("history_keep", 500)))
    except OSError as e:
        warn(f"Not written to the history: {e}")

def history_load(limit: int = 0, baseline: Optional[str] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        with open(_HISTORY_FILE, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    rec = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                if baseline and rec.get("baseline") != baseline:
                    continue
                out.append(rec)
    except OSError:
        return []
    return out[-limit:] if limit > 0 else out

def history_trim(keep: int) -> None:
    if keep <= 0:
        return
    try:
        with open(_HISTORY_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        if len(lines) <= keep:
            return
        with open(_HISTORY_FILE, "w", encoding="utf-8") as f:
            f.writelines(lines[-keep:])
    except OSError:
        pass

def history_clear() -> bool:
    try:
        if _HISTORY_FILE.exists():
            _HISTORY_FILE.unlink()
        return True
    except OSError as e:
        err(f"Cannot clear history: {e}")
        return False

def render_history(recs: List[Dict[str, Any]]) -> None:
    if not recs:
        info("History is empty.")
        return
    rows = []
    for r in recs:
        ms = r.get("max_severity") or "-"
        msc = sev_label(ms) if ms in _SEV_RANK else color(str(ms), C.DIM)
        sig = r.get("signature")
        rows.append([
            iso_to_local(r.get("ts", "")),
            color(str(r.get("event", "?")), C.CYAN),
            str(r.get("baseline") or "-"),
            str(r.get("total", "-")) if "total" in r else "-",
            msc,
            sig_badge(sig) if sig else color("-", C.DIM),
        ])
    table(["Time (local)", "Event", "Baseline", "Changes", "Max severity", "HMAC"], rows)

def history_trend(recs: List[Dict[str, Any]], width: int = 40) -> None:
    checks = [r for r in recs if r.get("event") == "check"]
    if not checks:
        return
    section("Change trend (last checks)")
    peak = max([int(r.get("total", 0) or 0) for r in checks] + [1])
    for r in checks[-15:]:
        n = int(r.get("total", 0) or 0)
        bar = "█" * max(0, int(width * n / peak)) if n else "·"
        ms = r.get("max_severity", "info")
        clr = _SEV_COLOR.get(ms, C.GREEN) if n else C.GREEN
        print(f"  │ {iso_to_local(r.get('ts',''))}  {color(bar, clr)} {n}")
