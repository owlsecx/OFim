from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import hmac
import json
import os
import sys

from .identity_constants import __version__
from .baseline_ops import accept_all, accept_paths, archive_baseline, baseline_info, render_baseline_info, resign_baseline
from .baseline_storage import BaselineError, UNTRUSTED, baseline_path, build_baseline, list_baselines, read_baseline, safe_name, sig_badge, verify_doc, write_baseline
from .colour_design_system import plain, set_no_color
from .compare_engine import filter_changes, gate_failed, run_check
from .config import CONFIG, CONFIG_PROBLEMS, HASH_ALGOS, _BASELINE_DIR, _DEFAULT_PATHS, ensure_dirs, save_config
from .demo_selftest import run_demo
from .exports import EXPORTERS, export_report, format_for
from .hashing_engine import hash_file
from .history_journal import history_clear, history_load, history_record, history_trend, render_history
from .hmac_key import key_id, load_key
from .interactive_modules import module_rules
from .posture_audit import posture_audit
from .rendering import render_posture, render_result, render_signature, render_summary
from .severity_model import CHANGE_TYPES, SEVERITIES
from .save_clipboard import write_private
from .single_file_tools import lookup_in_baseline, multi_hash, render_entry
from .ui_primitives import info, ok, table
from .walker import human_bytes, iso_to_local, norm_path, scan
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OFim init                               baseline the configured paths (~/OFim/baselines/default.json)
  OFim init -n web -p /var/www -p /etc/nginx --hash-algo blake2b
  OFim check                              diff the system against the default baseline
  OFim check -n web --min-severity high   only show high/critical changes
  OFim check --format sarif -o ofim.sarif --fail-on high    CI / cron gate
  OFim check -o report.html               the format follows the file name
  OFim check --accept                     accept all changes after review (re-signs)
  OFim paths --add /opt/app --remove /boot
  OFim baselines --verify                 verify every stored baseline's HMAC
  OFim posture -n default                 SUID / world-writable / capability inventory
  OFim hash /usr/bin/sudo --expect <hex>
  OFim history --limit 20
  OFim --demo                             sandboxed self-test

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached (default: high) or wrong option · 3 baseline cannot be trusted
            (altered, signature missing, other key or no key)
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            write_private(p, text)
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _set_no_color() -> None:
    set_no_color(True)

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="OFim", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OFim — Host File Integrity Monitor (HMAC-signed baselines, change rules, reports)")
    parser.add_argument("--version", action="version", version=f"OFim {__version__}")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--demo", action="store_true", help="run the sandboxed self-test and exit")
    parser.add_argument("--key-file", metavar="FILE", help="HMAC key file (default ~/OFim/hmac.key)")
    sub = parser.add_subparsers(dest="cmd", metavar="COMMAND")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-n", "--name", default=None, help="baseline name or path to .json")

    sp = sub.add_parser("init", aliases=["baseline"], help="build and sign a baseline")
    common(sp)
    sp.add_argument("-p", "--path", action="append", default=[], help="root to monitor (repeatable; default: configured paths)")
    sp.add_argument("-x", "--exclude", action="append", default=[], help="extra exclude glob (repeatable)")
    sp.add_argument("--hash-algo", choices=list(HASH_ALGOS), help="hash algorithm")
    sp.add_argument("--max-mb", type=int, help="skip hashing files larger than N MiB (0 = no cap)")
    sp.add_argument("--no-hash", action="store_true", help="metadata only (fast)")
    sp.add_argument("--cross-fs", action="store_true", help="descend into other filesystems")
    sp.add_argument("--root-prefix", default="", help="treat this dir as / for rules (mounted image)")
    sp.add_argument("--note", default="", help="free-text note stored in the baseline")
    sp.add_argument("-f", "--force", action="store_true", help="overwrite existing baseline (archived)")

    sp = sub.add_parser("check", aliases=["compare"], help="compare system against a baseline")
    common(sp)
    sp.add_argument("--min-severity", "--severity-floor", dest="floor", choices=SEVERITIES,
                    help="hide changes below this severity")
    sp.add_argument("--fail-on", choices=SEVERITIES + ["never"], help="exit 2 if any change ≥ level")
    sp.add_argument("--format", choices=list(EXPORTERS), help="report format (default: by the name of -o, else terminal view)")
    sp.add_argument("-o", "--output", help="write report to file")
    sp.add_argument("--kind", action="append", choices=list(CHANGE_TYPES), help="only these change kinds")
    sp.add_argument("--filter", help="only paths matching glob/substring")
    sp.add_argument("--limit", type=int, default=0, help="max changes to print")
    sp.add_argument("-q", "--quiet", action="store_true", help="summary only")
    sp.add_argument("--accept", action="store_true", help="accept the changes into the baseline; with --kind or --filter only the chosen ones")
    sp.add_argument("--ignore-mtime", action="store_true", help="do not report mtime-only changes")
    sp.add_argument("--no-history", action="store_true", help="do not write the history journal")

    sp = sub.add_parser("paths", help="list / add / remove monitored paths")
    sp.add_argument("--add", action="append", default=[], metavar="PATH")
    sp.add_argument("--remove", action="append", default=[], metavar="PATH")
    sp.add_argument("--exclude-add", action="append", default=[], metavar="GLOB")
    sp.add_argument("--exclude-remove", action="append", default=[], metavar="GLOB")
    sp.add_argument("--reset", action="store_true", help="restore default paths")

    sp = sub.add_parser("baselines", help="list / verify / inspect baselines")
    common(sp)
    sp.add_argument("--verify", action="store_true", help="verify HMAC of all (or -n) baselines")
    sp.add_argument("--inspect", action="store_true", help="show details of -n baseline")
    sp.add_argument("--find", metavar="QUERY", help="look up path/glob/hash prefix in -n baseline")
    sp.add_argument("--resign", action="store_true", help="re-sign -n baseline with current key")
    sp.add_argument("--force", action="store_true", help="with --resign: even if its signature does not verify")
    sp.add_argument("--json", action="store_true", help="JSON output")

    sp = sub.add_parser("verify", help="verify one baseline's signature (exit 3 if bad)")
    common(sp)

    sp = sub.add_parser("posture", help="risky-state inventory (SUID, world-writable, caps)")
    common(sp)
    sp.add_argument("--live", action="store_true", help="scan configured paths instead of a baseline")
    sp.add_argument("--json", action="store_true", help="JSON output")

    sp = sub.add_parser("hash", help="hash file(s) with one or all algorithms")
    sp.add_argument("files", nargs="+")
    sp.add_argument("--hash-algo", choices=list(HASH_ALGOS) + ["all"], default=None)
    sp.add_argument("--expect", help="expected digest (exit 2 on mismatch)")

    sp = sub.add_parser("history", help="show the change history journal")
    common(sp)
    sp.add_argument("--limit", type=int, default=30)
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--clear", action="store_true")

    sub.add_parser("rules", help="list detection rules")
    sp = sub.add_parser("demo", help="sandboxed self-test")
    sp.add_argument("--export-dir", help="also write demo reports in every format here")
    sp.add_argument("-q", "--quiet", action="store_true", help="compact change list")
    return parser

def _cli_init(a: argparse.Namespace) -> int:
    name = safe_name(Path(a.name).stem if a.name else CONFIG.get("default_baseline", "default"))
    path = baseline_path(a.name or name)
    if path.exists() and not a.force:
        print(f"[ERROR] {path} exists — use -f/--force to replace (old copy is archived)",
              file=sys.stderr)
        return 1
    roots = [norm_path(p) for p in a.path] or list(CONFIG["paths"])
    if not roots:
        print("[ERROR] no paths to monitor", file=sys.stderr); return 1
    if a.max_mb is not None:
        CONFIG["max_file_mb"] = max(0, a.max_mb)
    if a.no_hash:
        CONFIG["hash_content"] = False
    if a.cross_fs:
        CONFIG["one_filesystem"] = False
    excludes = list(CONFIG["excludes"]) + list(a.exclude)
    if a.root_prefix:
        rp = norm_path(a.root_prefix).rstrip("/") + "/"
        excludes = [rp.rstrip("/") + x if x.startswith("/") else x for x in excludes]
    key = load_key(create=True)
    if not key:
        return 1
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] not root — unreadable files are recorded without hashes", file=sys.stderr)
    doc = build_baseline(name, roots, algo=a.hash_algo or CONFIG["hash_algo"],
                         progress=sys.stdout.isatty(), note=a.note, excludes=excludes,
                         root_prefix=a.root_prefix)
    archive_baseline(path)
    if not write_baseline(doc, path, key):
        return 1
    st = doc["stats"]
    ok(f"baseline '{name}' → {path}")
    info(f"{len(doc['entries']):,} objects, {st['files']:,} files, {human_bytes(st['bytes'])}, "
         f"{st['errors']} errors, {st['elapsed_s']}s, {doc['algo']}, key {key_id(key)}")
    history_record("init", None, baseline=name, total=len(doc["entries"]))
    return 0

def _cli_check(a: argparse.Namespace) -> int:
    floor = a.floor or CONFIG.get("severity_floor", "info")
    fail_on = a.fail_on or CONFIG.get("fail_on", "high")
    if a.ignore_mtime:
        CONFIG["ignore_mtime"] = True
    ref = a.name or CONFIG.get("default_baseline", "default")
    res, status, msg = run_check(ref, progress=sys.stdout.isatty() and not a.output and not a.format)
    if res is None:
        print(f"[ERROR] {msg}", file=sys.stderr)
        if "not found" in msg:
            print("[hint] create one first:  OFim init", file=sys.stderr)
        return 1
    if not a.no_history:
        history_record("check", res)
    if a.kind or a.filter:
        res["changes"] = filter_changes(res, "info", a.kind, a.filter)
    rc = 0
    if a.format or a.output:
        rc = _emit(export_report(res, a.format or format_for(a.output), floor), a.output)
        if a.output:
            print(f"[*] {len(filter_changes(res, floor))} change(s), max severity "
                  f"{res['max_severity']}, signature {status}", file=sys.stderr)
    elif a.quiet:
        render_signature(status, msg)
        render_summary(res)
    else:
        render_result(res, floor=floor, verbose=True, limit=a.limit)
    if status in UNTRUSTED:
        print(f"[FAIL] baseline signature {status}: {msg}", file=sys.stderr)
        return 3
    if a.accept:
        if status != "valid":
            print(f"[ERROR] refusing --accept: signature {status}", file=sys.stderr)
            return 1
        if res["changes"]:
            if a.kind or a.filter:              # not what was left out of the list
                n = accept_paths(res, [c["path"] for c in res["changes"]])
            else:
                n = len(res["changes"]) if accept_all(res, note="accepted via CLI --accept") else 0
            if not n:
                return 1
            ok(f"{n} change(s) accepted → {res['baseline_path']}")
        return rc
    if gate_failed(res, fail_on):
        print(f"[FAIL] changes at or above '{fail_on}' detected", file=sys.stderr)
        return 2
    return rc

def _cli_paths(a: argparse.Namespace) -> int:
    changed = False
    if a.reset:
        CONFIG["paths"] = list(_DEFAULT_PATHS); changed = True
    for p in a.add:
        np_ = norm_path(p)
        if np_ not in CONFIG["paths"]:
            CONFIG["paths"].append(np_); changed = True
            print(f"[+] added {plain(np_)}" + ("" if os.path.exists(np_) else "  (does not exist yet)"))
    for p in a.remove:
        np_ = norm_path(p)
        if np_ in CONFIG["paths"]:
            CONFIG["paths"].remove(np_); changed = True
            print(f"[-] removed {np_}")
        else:
            print(f"[!] not monitored: {np_}", file=sys.stderr)
    for g in a.exclude_add:
        if g not in CONFIG["excludes"]:
            CONFIG["excludes"].append(g); changed = True
            print(f"[+] exclude {g}")
    for g in a.exclude_remove:
        if g in CONFIG["excludes"]:
            CONFIG["excludes"].remove(g); changed = True
            print(f"[-] exclude {g}")
    if changed and not save_config(CONFIG):
        return 1
    print("monitored paths:")
    for p in CONFIG["paths"]:
        print(f"  {p}{'' if os.path.exists(p) else '  (missing)'}")
    print("excludes:")
    for g in CONFIG["excludes"]:
        print(f"  {g}")
    return 0

def _cli_baselines(a: argparse.Namespace) -> int:
    key = load_key(create=False)
    if a.name and (a.inspect or a.find or a.resign):
        path = baseline_path(a.name)
        if a.resign:
            good, msg = resign_baseline(path, force=a.force)
            print(("[+] " if good else "[ERROR] ") + msg, file=sys.stderr if not good else sys.stdout)
            return 0 if good else 1
        try:
            doc = read_baseline(path)
        except BaselineError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if a.find:
            hits = lookup_in_baseline(doc, a.find)
            if a.json:
                return _emit(json.dumps(hits, indent=2), None)
            for e in hits:
                render_entry(e)
            if not hits:
                print("no matches")
            return 0
        if a.json:
            st, msg = verify_doc(doc, key)
            meta = {k: v for k, v in doc.items() if k != "entries"}
            meta.update(baseline_info(doc), signature_status=st, signature_message=msg)
            return _emit(json.dumps(meta, indent=2, default=str), None)
        render_baseline_info(doc, path, key)
        return 0
    bl = list_baselines()
    if a.name:
        want = baseline_path(a.name)
        bl = [b for b in bl if Path(b["path"]) == want] or (
            [{"path": str(want), "name": want.stem, "status": "missing", "objects": 0}]
            if not want.exists() else [{"path": str(want), "name": want.stem}])
        if bl and "status" not in bl[0]:
            try:
                st, _ = verify_doc(read_baseline(want), key)
            except BaselineError:
                st = "corrupt"
            bl[0].update(status=st, objects=0)
    if a.json:
        return _emit(json.dumps(bl, indent=2, default=str), None)
    if not bl:
        print(f"no baselines in {_BASELINE_DIR}"); return 0
    bad = 0
    rows = []
    for b in bl:
        if b["status"] != "valid":
            bad += 1
        rows.append([b["name"], sig_badge(b["status"]), f"{b.get('objects', 0):,}",
                     str(b.get("algo", "?")), iso_to_local(b.get("created", "")), b["path"]])
    table(["Name", "HMAC", "Objects", "Algo", "Created", "File"], rows, max_col=60)
    if a.verify and bad:
        return 3
    return 0

def _cli_verify(a: argparse.Namespace) -> int:
    path = baseline_path(a.name or CONFIG.get("default_baseline", "default"))
    try:
        doc = read_baseline(path)
    except BaselineError as e:
        print(f"[ERROR] {e}", file=sys.stderr); return 1
    st, msg = verify_doc(doc, load_key(create=False))
    render_signature(st, msg)
    return 0 if st == "valid" else 3

def _cli_posture(a: argparse.Namespace) -> int:
    if a.live:
        entries, _ = scan(CONFIG["paths"], hash_content=False, progress=sys.stdout.isatty())
        prefix = ""
    else:
        try:
            doc = read_baseline(baseline_path(a.name or CONFIG.get("default_baseline", "default")))
        except BaselineError as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            print("[hint] use --live to scan configured paths directly", file=sys.stderr)
            return 1
        entries, prefix = doc.get("entries", {}), doc.get("root_prefix", "")
    post = posture_audit(entries, prefix)
    if a.json:
        slim = {k: [{f: e.get(f) for f in ("path", "perm", "owner", "group", "caps", "target")}
                    for e in v] for k, v in post.items()}
        return _emit(json.dumps(slim, indent=2), None)
    render_posture(post, limit=50)
    return 0

def _cli_hash(a: argparse.Namespace) -> int:
    rc = 0
    algo = a.hash_algo or CONFIG["hash_algo"]
    for f in a.files:
        p = norm_path(f)
        if algo == "all":
            hs = multi_hash(p)
            if "error" in hs:
                print(f"[ERROR] {p}: {hs['error']}", file=sys.stderr); rc = 1; continue
            for k, v in hs.items():
                print(f"{k:<9} {v}  {plain(p)}")
            digests = list(hs.values())
        else:
            h, e = hash_file(p, algo)
            if e or not h:
                print(f"[ERROR] {p}: {e}", file=sys.stderr); rc = 1; continue
            print(f"{h}  {plain(p)}")
            digests = [h]
        if a.expect:
            if any(d and hmac.compare_digest(d, a.expect.strip().lower()) for d in digests):
                print(f"[OK] {p} matches expected digest", file=sys.stderr)
            else:
                print(f"[FAIL] {p} does NOT match expected digest", file=sys.stderr); rc = 2
    return rc

def _cli_history(a: argparse.Namespace) -> int:
    if a.clear:
        return 0 if history_clear() else 1
    name = Path(a.name).stem if a.name else None
    recs = history_load(limit=max(0, a.limit), baseline=name)
    if a.json:
        return _emit(json.dumps(recs, indent=2), None)
    render_history(recs)
    history_trend(recs)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.no_color:
        _set_no_color()
    if args.key_file:
        state._KEY_OVERRIDE = args.key_file
    if args.demo or args.cmd == "demo":
        return run_demo(verbose=not getattr(args, "quiet", False),
                        export_dir=getattr(args, "export_dir", None))
    if not args.cmd:
        parser.error("no command given")
    for problem in CONFIG_PROBLEMS:
        print(f"[!] {problem}", file=sys.stderr)
    ensure_dirs()
    handlers = {
        "init": _cli_init, "baseline": _cli_init,
        "check": _cli_check, "compare": _cli_check,
        "paths": _cli_paths, "baselines": _cli_baselines, "verify": _cli_verify,
        "posture": _cli_posture, "hash": _cli_hash, "history": _cli_history,
        "rules": lambda _a: (module_rules(), 0)[1],
    }
    fn = handlers.get(args.cmd)
    if not fn:
        parser.print_help()
        return 1
    return int(fn(args) or 0)
