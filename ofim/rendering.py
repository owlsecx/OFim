from __future__ import annotations

from .colour_design_system import plain
from .baseline_storage import UNTRUSTED
from typing import Any, Dict, List

from .baseline_storage import sig_badge
from .change_desc import describe_change
from .colour_design_system import C, color
from .compare_engine import filter_changes
from .hashing_engine import decode_capabilities, perm_string
from .rule_engine import RULES, _mode
from .severity_model import SEVERITIES, _SEV_COLOR, change_label, sev_label, sev_rank
from .ui_primitives import err, hint, ok, section, table, warn
from .walker import human_bytes, iso_to_local

# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════


def render_signature(status: str, msg: str) -> None:
    if status == "valid":
        ok(f"Baseline signature {sig_badge(status)} {msg}")
    elif status in UNTRUSTED:
        err(f"Baseline signature {sig_badge(status)} {msg}")
        warn("Treat every result below as untrusted — the reference itself may be forged.")
    else:
        warn(f"Baseline signature {sig_badge(status)} {msg}")

def render_summary(res: Dict[str, Any]) -> None:
    section("Summary")
    print(f"  │ Baseline   : {color(str(res.get('baseline')), C.CYAN)}  "
          f"{color('created ' + iso_to_local(res.get('baseline_created', '')), C.DIM)}")
    print(f"  │ Algorithm  : {res.get('algo')}")
    print(f"  │ Roots      : {plain(', '.join(res.get('roots', []))) or '-'}")
    if res.get("root_prefix"):
        print(f"  │ Root prefix: {res['root_prefix']}  {color('(paths mapped for rules)', C.DIM)}")
    print(f"  │ Objects    : {res.get('objects_baseline', 0):,} baseline → "
          f"{res.get('objects_current', 0):,} now")
    ss = res.get("scan_stats") or {}
    if ss:
        print(f"  │ Scan       : {ss.get('files', 0):,} files, {ss.get('dirs', 0):,} dirs, "
              f"{human_bytes(ss.get('bytes', 0))} in {ss.get('elapsed_s', 0)}s, "
              f"{ss.get('errors', 0)} errors")
        for n, text in ((ss.get("not_hashed", 0), "file(s) without a hash (unreadable or above max_file_mb): only size and time are watched"),
                        (res.get("hidden", 0), "object(s) of the baseline lie in folders that cannot be opened now"),
                        (ss.get("excluded", 0), "object(s) left out by the exclusion patterns"),
                        (ss.get("skipped_other_fs", 0), "folder(s) on other file systems not entered")):
            if n:
                print(f"  │ Not checked: {color(f'{n:,} {text}', C.ORANGE)}")
    cnt = res.get("counts", {})
    parts = [f"{change_label(k)}{color(str(v), C.WHITE + C.BOLD)}" for k, v in cnt.items() if v]
    print(f"  │ Changes    : {len(res.get('changes', []))} objects" + (f", {res['moved']} moved" if res.get("moved") else ""))
    for i in range(0, len(parts), 3):
        print("  │   " + "   ".join(parts[i:i + 3]))
    sv = res.get("severity_counts", {})
    print("  │ Severity   : " + "  ".join(
        color(f"{s.upper()} {sv.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES))
    ms = res.get("max_severity", "none")
    if ms == "none":
        blind = (ss.get("errors", 0) or 0) + (ss.get("not_hashed", 0) or 0) + res.get("hidden", 0)
        if not res.get("objects_current"):
            print(f"  │ Verdict    : {color('nothing was compared', C.ORANGE)}")
        elif blind:
            print(f"  │ Verdict    : {color('no changes in what could be read', C.ORANGE)}")
        else:
            print(f"  │ Verdict    : {color('✔ INTEGRITY INTACT — no changes', C.GREEN + C.BOLD)}")
    else:
        print(f"  │ Verdict    : {sev_label(ms)} {color('changes detected', C.WHITE)}")

def render_changes(changes: List[Dict[str, Any]], verbose: bool = True,
                   limit: int = 0) -> None:
    if not changes:
        ok("No changes at or above the selected severity floor.")
        return
    section(f"Changes ({len(changes)})")
    shown = changes[:limit] if limit > 0 else changes
    for c in shown:
        print(f"  │ {sev_label(c['severity'])} {change_label(c['kind'])} "
              f"{color(plain(c['path']), C.WHITE)}")
        if verbose:
            for ln in describe_change(c):
                print(f"  │        {color(ln, C.DIM)}")
            for h in c.get("rules", []):
                print(f"  │        {color('⚑ ' + h['id'], _SEV_COLOR.get(h['severity'], C.WHITE))} "
                      f"{color(h['title'], C.WHITE)} {color('— ' + plain(h['why']), C.DIM)}")
    if limit and len(changes) > limit:
        hint(f"{len(changes) - limit} more change(s) not shown — export a report for all.")

def render_rule_hits(changes: List[Dict[str, Any]]) -> None:
    agg: Dict[str, List[str]] = {}
    for c in changes:
        for h in c.get("rules", []):
            agg.setdefault(h["id"], []).append(c["path"])
    if not agg:
        return
    section("Rule hits")
    rows = []
    for rid in sorted(agg, key=lambda r: (-sev_rank(RULES[r][1]), r)):
        rows.append([color(rid, C.CYAN), RULES[rid][0], sev_label(RULES[rid][1]), str(len(agg[rid]))])
    table(["Rule", "Title", "Default", "Hits"], rows, max_col=56)

def render_result(res: Dict[str, Any], floor: str = "info", verbose: bool = True,
                  limit: int = 0) -> None:
    sig = res.get("signature") or {}
    if sig:
        print()
        render_signature(sig.get("status", "?"), sig.get("message", ""))
    render_summary(res)
    ch = filter_changes(res, floor)
    hidden = len(res.get("changes", [])) - len(ch)
    render_changes(ch, verbose=verbose, limit=limit)
    render_rule_hits(ch)
    if hidden:
        hint(f"{hidden} change(s) below severity floor '{floor}' hidden.")
    errs = res.get("scan_errors") or []
    if errs:
        section(f"Scan errors (first {min(len(errs), 8)} of {len(errs)})")
        for e in errs[:8]:
            print(f"  │ {color(plain(e['path']), C.DIM)} — {plain(e['error'])}")

def render_posture(post: Dict[str, List[Dict[str, Any]]], limit: int = 15) -> None:
    labels = {
        "suid": ("SUID binaries", C.RED), "sgid": ("SGID binaries", C.ORANGE),
        "world_writable": ("World-writable (non-sticky)", C.RED),
        "capabilities": ("Files with capabilities", C.ORANGE),
        "hidden_exec": ("Hidden executables", C.ORANGE),
        "temp_symlinks": ("Symlinks into temp dirs", C.RED),
        "orphaned": ("Orphaned owner/group (no name)", C.YELLOW),
        "unreadable": ("Unreadable files", C.DIM),
    }
    section("Posture overview")
    for k, (lbl, clr) in labels.items():
        n = len(post.get(k, []))
        print(f"  │ {lbl:<32} {color(str(n), clr if n else C.GREEN)}")
    for k, (lbl, clr) in labels.items():
        items = post.get(k, [])
        if not items:
            continue
        section(f"{lbl} ({len(items)})")
        for e in items[:limit]:
            extra = ""
            if k == "capabilities":
                extra = "  " + ", ".join(decode_capabilities(e.get("caps")))
            elif k == "temp_symlinks":
                extra = f"  → {e.get('target')}"
            elif k == "unreadable":
                extra = f"  ({e.get('error')})"
            print(f"  │ {color(perm_string(_mode(e)), clr)} {e.get('owner')}:{e.get('group')} "
                  f"{color(plain(e['path']), C.WHITE)}{color(plain(extra), C.DIM)}")
        if len(items) > limit:
            print(f"  │ {color(f'… {len(items) - limit} more', C.DIM)}")
