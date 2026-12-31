from __future__ import annotations

from .colour_design_system import plain
from pathlib import Path
from typing import Any, Dict, List, Optional
import hmac
import os
import shutil

from .identity_constants import __author__, __version__, __website__
from .baseline_ops import accept_all, accept_paths, archive_baseline, render_baseline_info, resign_baseline
from .baseline_storage import BaselineError, baseline_path, build_baseline, list_baselines, read_baseline, safe_name, sig_badge, verify_doc, write_baseline
from .colour_design_system import C, color, pause
from .compare_engine import filter_changes, run_check
from .config import CONFIG, HASH_ALGOS, _BASELINE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, _DEFAULT_EXCLUDES, _DEFAULT_PATHS, _HISTORY_FILE, save_config
from .demo_selftest import run_demo
from .exports import offer_export
from .hashing_engine import collect_entry
from .history_journal import history_clear, history_load, history_record, history_trend, render_history
from .hmac_key import key_file_perms_ok, key_id, key_path, load_key
from .posture_audit import posture_audit
from .rendering import render_posture, render_result, render_signature, render_summary
from .rule_engine import RULES, _PATH_DIRS
from .save_clipboard import offer_clipboard
from .severity_model import _SEV_RANK, change_label, sev_label
from .single_file_tools import guess_algo, lookup_in_baseline, multi_hash, render_entry
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, table, warn, wrap_print
from .walker import human_bytes, is_excluded, iso_to_local, norm_path, scan

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"result": None}

def _pick_baseline(prompt: str = "Baseline name or path") -> Optional[str]:
    bl = list_baselines()
    if bl:
        section("Stored baselines")
        for i, b in enumerate(bl, 1):
            print(f"  │ {color(f'[{i}]', C.GREEN)} {b['name']:<20} {sig_badge(b['status'])} "
                  f"{color(str(b['objects']) + ' objects', C.DIM)}  "
                  f"{color(iso_to_local(b.get('created', '')), C.DIM)}")
        print()
    v = ask(prompt, CONFIG.get("default_baseline", "default"))
    if v.isdigit() and bl and 1 <= int(v) <= len(bl):
        return bl[int(v) - 1]["path"]
    return v or None

def _root_warning() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        warn("Not running as root — unreadable system files will be recorded by metadata only.")

def _ask_floor(default: Optional[str] = None) -> str:
    d = default or CONFIG.get("severity_floor", "info")
    v = ask("Severity floor (critical/high/medium/low/info)", d).lower()
    return v if v in _SEV_RANK else d

def module_init() -> None:
    print_header("Initialize / Rebuild Baseline")
    _root_warning()
    name = safe_name(ask("Baseline name", CONFIG.get("default_baseline", "default")))
    path = baseline_path(name)
    paths = list(CONFIG["paths"])
    section("Monitored paths")
    for p in paths:
        flag = color("✔", C.GREEN) if os.path.exists(p) else color("✘ missing", C.RED)
        print(f"  │ {flag} {p}")
    extra = ask("Extra paths for this baseline (comma-separated, blank = none)", "")
    for x in [s.strip() for s in extra.split(",") if s.strip()]:
        paths.append(norm_path(x))
    if not paths:
        err("No paths to monitor. Add some under 'Monitored paths'."); return
    algo = ask(f"Hash algorithm ({'/'.join(HASH_ALGOS)})", CONFIG["hash_algo"]).lower()
    if algo not in HASH_ALGOS:
        warn(f"Unknown algorithm — using {CONFIG['hash_algo']}"); algo = CONFIG["hash_algo"]
    note = ask("Note (optional)", "")
    if path.exists() and not confirm(f"Baseline '{name}' exists — archive and replace it?", False):
        info("Cancelled."); return
    key = load_key(create=True)
    if not key:
        err("No HMAC key — cannot sign baseline."); return
    info(f"Scanning {len(paths)} root(s) with {algo} …")
    doc = build_baseline(name, paths, algo=algo, progress=True, note=note)
    archive_baseline(path)
    if write_baseline(doc, path, key):
        st = doc["stats"]
        ok(f"Baseline '{name}' written → {color(str(path), C.CYAN)}")
        info(f"{len(doc['entries']):,} objects · {st['files']:,} files · {human_bytes(st['bytes'])} · "
             f"{st['elapsed_s']}s · {st['errors']} errors")
        info(f"Signed with HMAC-SHA256, key id {key_id(key)}")
        history_record("init", None, baseline=name, total=len(doc["entries"]))
        if st["errors"]:
            hint("Run as root to hash every file; see 'Baselines → inspect' for errors.")

def _do_check(ref: str, progress: bool = True) -> Optional[Dict[str, Any]]:
    info("Re-scanning monitored roots …")
    res, status, msg = run_check(ref, progress=progress)
    if res is None:
        err(msg)
        return None
    history_record("check", res)
    _LAST["result"] = res
    return res

def module_check() -> None:
    print_header("Integrity Check")
    ref = _pick_baseline()
    if not ref:
        return
    floor = _ask_floor()
    res = _do_check(ref)
    if not res:
        return
    render_result(res, floor=floor, verbose=True, limit=200)
    offer_export(res, floor)
    if res["changes"] and res.get("signature", {}).get("status") == "valid":
        print()
        if confirm("Review complete — accept ALL changes into the baseline?", False):
            p = accept_all(res)
            if p:
                ok(f"Baseline updated (previous copy archived) → {p}")

def module_quick() -> None:
    print_header("Quick Check (summary)")
    ref = _pick_baseline()
    if not ref:
        return
    res = _do_check(ref)
    if not res:
        return
    sig = res.get("signature", {})
    render_signature(sig.get("status", "?"), sig.get("message", ""))
    render_summary(res)
    top = filter_changes(res, "high")
    if top:
        section(f"High / critical ({len(top)})")
        for c in top[:15]:
            print(f"  │ {sev_label(c['severity'])} {change_label(c['kind'])} {plain(c['path'])}")
        if len(top) > 15:
            hint(f"{len(top) - 15} more, see the integrity check.")

def module_paths() -> None:
    while True:
        print_header("Monitored Paths")
        for i, p in enumerate(CONFIG["paths"], 1):
            ex = os.path.exists(p)
            print(f"  {color(f'[{i}]', C.GREEN)}  {p:<40} "
                  f"{color('ok', C.GREEN) if ex else color('missing', C.RED)}")
        if not CONFIG["paths"]:
            info("No paths configured.")
        print()
        ch = menu_choice({"A": "Add path(s)", "R": "Remove path", "P": "Add common preset",
                          "D": "Reset to defaults", "B": "Back"})
        if ch in (None,):
            continue
        if ch == "B":
            return
        if ch == "A":
            raw = ask("Path(s) to add (comma-separated)")
            for x in [s.strip() for s in raw.split(",") if s.strip()]:
                np_ = norm_path(x)
                if np_ in CONFIG["paths"]:
                    warn(f"Already monitored: {np_}")
                    continue
                if not os.path.exists(np_):
                    warn(f"{np_} does not exist (added anyway)")
                CONFIG["paths"].append(np_)
                ok(f"Added {np_}")
        elif ch == "R":
            v = ask("Number or path to remove")
            target = None
            if v.isdigit() and 1 <= int(v) <= len(CONFIG["paths"]):
                target = CONFIG["paths"][int(v) - 1]
            elif norm_path(v) in CONFIG["paths"]:
                target = norm_path(v)
            if target:
                CONFIG["paths"].remove(target); ok(f"Removed {target}")
            else:
                err("Not found.")
        elif ch == "P":
            presets = {
                "1": ("Persistence (cron, systemd, ssh, profile)", [
                    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/var/spool/cron",
                    "/etc/systemd/system", "/lib/systemd/system", "/etc/ssh",
                    "/etc/profile.d", "/root/.ssh"]),
                "2": ("Libraries & modules", ["/lib", "/lib64", "/usr/lib", "/usr/lib64"]),
                "3": ("Web roots", ["/var/www", "/srv"]),
                "4": ("Home SSH keys", [str(Path.home() / ".ssh")]),
            }
            for k, (lbl, ps) in presets.items():
                print(f"  {color(f'[{k}]', C.GREEN)}  {lbl}  {color(', '.join(ps), C.DIM)}")
            sel = presets.get(ask("Preset"))
            if sel:
                for p in sel[1]:
                    if p not in CONFIG["paths"]:
                        CONFIG["paths"].append(p)
                ok(f"Preset added: {sel[0]}")
        elif ch == "D":
            CONFIG["paths"] = list(_DEFAULT_PATHS); ok("Defaults restored.")
        save_config(CONFIG)

def module_excludes() -> None:
    while True:
        print_header("Exclusion Patterns (glob)")
        for i, p in enumerate(CONFIG["excludes"], 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {p}")
        print()
        ch = menu_choice({"A": "Add pattern", "R": "Remove pattern", "T": "Test a path",
                          "D": "Reset to defaults", "B": "Back"})
        if ch == "B":
            return
        if ch == "A":
            v = ask("Glob (matches full path or basename, e.g. */logs/* or *.log)")
            if v and v not in CONFIG["excludes"]:
                CONFIG["excludes"].append(v); ok(f"Added {v}")
        elif ch == "R":
            v = ask("Number or pattern")
            if v.isdigit() and 1 <= int(v) <= len(CONFIG["excludes"]):
                ok(f"Removed {CONFIG['excludes'].pop(int(v) - 1)}")
            elif v in CONFIG["excludes"]:
                CONFIG["excludes"].remove(v); ok(f"Removed {v}")
            else:
                err("Not found.")
        elif ch == "T":
            v = norm_path(ask("Path to test"))
            if is_excluded(v, CONFIG["excludes"]):
                warn(f"{v} is EXCLUDED")
            else:
                ok(f"{v} would be monitored")
        elif ch == "D":
            CONFIG["excludes"] = list(_DEFAULT_EXCLUDES); ok("Defaults restored.")
        save_config(CONFIG)

def module_baselines() -> None:
    while True:
        print_header("Baselines")
        bl = list_baselines()
        if bl:
            rows = [[str(i), b["name"], sig_badge(b["status"]), f"{b['objects']:,}",
                     b.get("algo", "?"), iso_to_local(b.get("created", "")),
                     human_bytes(b.get("size", 0))] for i, b in enumerate(bl, 1)]
            table(["#", "Name", "HMAC", "Objects", "Algo", "Created", "Size"], rows)
        else:
            info(f"No baselines in {_BASELINE_DIR}")
        print()
        ch = menu_choice({"I": "Inspect baseline", "V": "Verify all signatures",
                          "F": "Find file / hash in baseline", "R": "Re-sign with current key",
                          "D": "Delete a stored baseline", "N": "Set default baseline",
                          "B": "Back"})
        if ch == "B":
            return
        if ch in ("I", "F", "R", "D", "N"):
            ref = _pick_baseline()
            if not ref:
                continue
            path = baseline_path(ref)
            if ch == "N":
                CONFIG["default_baseline"] = Path(path).stem
                save_config(CONFIG); ok(f"Default baseline → {CONFIG['default_baseline']}")
                continue
            if ch == "D":
                if not path.is_file():
                    err("Not found."); continue
                if confirm(f"Delete {path}? (a copy is archived first)", False):
                    archive_baseline(path)
                    try:
                        path.unlink(); ok("Deleted.")
                        history_record("delete", None, baseline=path.stem)
                    except OSError as e:
                        err(str(e))
                continue
            if ch == "R":
                good, msg = resign_baseline(path)
                (ok if good else err)(msg)
                if not good and "refusing" in msg and confirm("Force re-sign anyway?", False):
                    good, msg = resign_baseline(path, force=True)
                    (ok if good else err)(msg)
                continue
            try:
                doc = read_baseline(path)
            except BaselineError as e:
                err(str(e)); continue
            key = load_key(create=False)
            if ch == "I":
                render_baseline_info(doc, path, key)
                errs = doc.get("errors") or []
                if errs:
                    section(f"Recorded scan errors ({len(errs)})")
                    for e in errs[:15]:
                        print(f"  │ {color(e.get('path', '?'), C.DIM)} — {e.get('error')}")
                post = posture_audit(doc.get("entries", {}), doc.get("root_prefix", ""))
                render_posture(post, limit=8)
            else:
                q = ask("Path, glob, substring or hash prefix")
                hits = lookup_in_baseline(doc, q) if q else []
                section(f"Matches ({len(hits)})")
                for e in hits[:40]:
                    render_entry(e)
                if len(hits) > 40:
                    hint(f"{len(hits) - 40} more not shown.")
        elif ch == "V":
            key = load_key(create=False)
            section("Signature verification")
            for b in bl:
                try:
                    doc = read_baseline(Path(b["path"]))
                    st, msg = verify_doc(doc, key)
                except BaselineError as e:
                    st, msg = "corrupt", str(e)
                print(f"  │ {b['name']:<20} {sig_badge(st)} {color(msg, C.DIM)}")
        pause()

def module_accept() -> None:
    print_header("Accept Changes (update baseline)")
    res = _LAST.get("result")
    if res and confirm(f"Use last check result for '{res.get('baseline')}'?", True):
        pass
    else:
        ref = _pick_baseline()
        if not ref:
            return
        res = _do_check(ref)
        if not res:
            return
    sig = res.get("signature", {})
    if sig.get("status") != "valid":
        render_signature(sig.get("status", "?"), sig.get("message", ""))
        if not confirm("Signature is not valid — accept anyway?", False):
            return
    ch = res.get("changes", [])
    if not ch:
        ok("Nothing to accept — baseline matches the system."); return
    for i, c in enumerate(ch[:100], 1):
        print(f"  {color(f'[{i}]', C.GREEN)} {sev_label(c['severity'])} {change_label(c['kind'])} {plain(c['path'])}")
    if len(ch) > 100:
        hint(f"{len(ch) - 100} more not listed.")
    print()
    v = ask("Accept: A = all, numbers e.g. 1,3,5-8, blank = cancel", "")
    if not v:
        info("Cancelled."); return
    if v.upper() == "A":
        p = accept_all(res)
        if p:
            ok(f"All {len(ch)} change(s) accepted → {p}")
        _LAST["result"] = None
        return
    picked: List[str] = []
    for part in v.split(","):
        part = part.strip()
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                rng = range(int(a), int(b) + 1)
            else:
                rng = range(int(part), int(part) + 1)
        except ValueError:
            warn(f"Ignoring '{part}'"); continue
        for i in rng:
            if 1 <= i <= len(ch):
                picked.append(ch[i - 1]["path"])
    n = accept_paths(res, picked)
    ok(f"Accepted {n} path(s).") if n else warn("Nothing accepted.")
    _LAST["result"] = None

def module_posture() -> None:
    print_header("Posture Audit (risky state)")
    v = ask("Baseline to audit (blank = live scan of monitored paths)", "")
    if v:
        try:
            doc = read_baseline(baseline_path(v))
        except BaselineError as e:
            err(str(e)); return
        entries, prefix = doc.get("entries", {}), doc.get("root_prefix", "")
    else:
        _root_warning()
        entries, stats = spinner_run(scan, CONFIG["paths"], hash_content=False, label="scanning")
        prefix = ""
        info(f"{len(entries):,} objects scanned (metadata only) in {stats.elapsed:.1f}s")
    render_posture(posture_audit(entries, prefix))

def module_hash() -> None:
    print_header("Hash / Verify a File")
    p = norm_path(ask("File path"))
    if not os.path.isfile(p):
        err("Not a regular file (or not found)."); return
    hs = spinner_run(multi_hash, p, label="hashing")
    if "error" in hs:
        err(f"Cannot read: {hs['error']}"); return
    e = collect_entry(p, hash_content=False)
    render_entry(e)
    section("Digests")
    for a, h in hs.items():
        print(f"  │ {a:<9} {color(str(h), C.CYAN)}")
    exp = ask("Expected hash to compare (blank = skip)", "").lower()
    if exp:
        match = [a for a, h in hs.items() if h and hmac.compare_digest(h, exp)]
        if match:
            ok(f"MATCH ({', '.join(match)})")
        else:
            err(f"NO MATCH — length suggests {', '.join(guess_algo(exp)) or 'unknown algo'}")
    offer_clipboard(hs.get(CONFIG["hash_algo"]) or "")

def module_history() -> None:
    print_header("Change History")
    recs = history_load(limit=40)
    render_history(recs)
    history_trend(recs)
    print()
    ch = menu_choice({"D": "Show details of an entry", "C": "Clear history", "B": "Back"})
    if ch == "C" and confirm("Clear the entire history journal?", False):
        if history_clear():
            ok("History cleared.")
    elif ch == "D" and recs:
        v = ask(f"Entry number 1-{len(recs)} (1 = oldest shown)", str(len(recs)))
        if not v.isdigit() or not 1 <= int(v) <= len(recs):
            err("Invalid entry."); return
        r = recs[int(v) - 1]
        section(f"{r.get('event')} @ {iso_to_local(r.get('ts', ''))}")
        for k, val in r.items():
            if k == "top":
                continue
            print(f"  │ {k:<13} {val}")
        for t in r.get("top", []):
            print(f"  │   {sev_label(t['severity'])} {change_label(t['kind'])} {plain(t['path'])}")

def module_rules() -> None:
    print_header("Detection Rules")
    rows = [[color(rid, C.CYAN), t, sev_label(s)] for rid, (t, s) in RULES.items()]
    table(["Rule", "Title", "Default severity"], rows, max_col=60)
    print()
    section("PATH directories treated as binary locations")
    wrap_print(", ".join(_PATH_DIRS))
    print()
    hint("A change's severity = max(base severity of change type, all rule hits).")

def module_demo() -> None:
    run_demo(verbose=True)

def module_key() -> None:
    print_header("HMAC Key Management")
    key = load_key(create=False)
    good, msg = key_file_perms_ok()
    print(f"  │ Key file   : {key_path()}")
    print(f"  │ Key id     : {color(key_id(key), C.CYAN) if key else color('none', C.RED)}")
    print(f"  │ Protection : {color('ok', C.GREEN) if good else color('WEAK', C.RED)} {color(msg, C.DIM)}")
    print()
    hint("Keep a copy of the key OFF this host (or set OFIM_HMAC_KEY / --key-file) so an")
    hint("intruder with root cannot silently re-sign a forged baseline.")
    print()
    ch = menu_choice({"G": "Generate key (if missing)", "R": "Rotate key + re-sign valid baselines",
                      "B": "Back"})
    if ch == "G":
        k = load_key(create=True)
        ok(f"Key ready: {key_id(k)}") if k else err("Could not create key.")
    elif ch == "R":
        if os.environ.get("OFIM_HMAC_KEY"):
            err("Key comes from OFIM_HMAC_KEY — rotate it there."); return
        if not confirm("Rotate the HMAC key? Only baselines that verify now are re-signed.", False):
            return
        old = load_key(create=False)
        valid: List[Path] = []
        for b in list_baselines():
            if b["status"] == "valid":
                valid.append(Path(b["path"]))
            else:
                warn(f"{b['name']}: {b['status']} — will NOT be re-signed")
        kp = key_path()
        try:
            if kp.exists():
                shutil.copy2(kp, kp.with_name(kp.name + ".old"))
                kp.unlink()
        except OSError as e:
            err(f"Cannot rotate: {e}"); return
        new = load_key(create=True)
        if not new:
            err("Key generation failed."); return
        for p in valid:
            good, msg = resign_baseline(p, new, force=True)      # verified with the old key above
            (ok if good else err)(f"{p.stem}: {msg}")
        ok(f"Key rotated {key_id(old)} → {key_id(new)} (old key saved as {kp.name}.old)")
        history_record("key-rotate", None, old=key_id(old), new=key_id(new))

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = [k for k in _DEFAULT_CONFIG if k not in ("paths", "excludes")]
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<17} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            paths, exc = CONFIG["paths"], CONFIG["excludes"]
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            CONFIG["paths"], CONFIG["excludes"] = paths, exc
            save_config(CONFIG); ok("Defaults restored (paths/excludes kept)."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if k == "hash_algo":
                    if v.lower() not in HASH_ALGOS:
                        raise ValueError("choose " + "/".join(HASH_ALGOS))
                    nv: Any = v.lower()
                elif k in ("severity_floor", "fail_on"):
                    if v.lower() not in list(_SEV_RANK) + (["never"] if k == "fail_on" else []):
                        raise ValueError("choose critical/high/medium/low/info")
                    nv = v.lower()
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 0 <= nv <= 1_000_000:
                        raise ValueError("out of range")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OFim")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Store   : {_BASELINE_DIR}")
    info(f"History : {_HISTORY_FILE}")
    print()
    section("How it works")
    wrap_print("OFim records a signed snapshot (hash + metadata) of every object under the "
               "monitored paths. Each check re-scans those paths read-only, diffs them against "
               "the snapshot and grades every change with the rule engine. The snapshot is "
               "protected by HMAC-SHA256 so edits to the baseline file are detected.")
    section("Hash algorithms")
    for a, d in HASH_ALGOS.items():
        print(f"  │ {a:<9} {color(d, C.DIM)}")
    print()
    hint("Run as root for full coverage; store the HMAC key off-host for strong assurance.")
    hint("OFim never modifies monitored files (O_RDONLY | O_NOFOLLOW | O_NOATIME).")
