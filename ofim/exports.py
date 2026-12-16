from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Tuple
import csv
import io
import json
import re

from .identity_constants import __version__, __website__
from .baseline_storage import safe_name
from .change_desc import change_summary_line, describe_change
from .colour_design_system import C, color
from .compare_engine import filter_changes
from .rule_engine import RULES
from .save_clipboard import offer_clipboard, offer_save
from .severity_model import SEVERITIES, _SARIF_LEVEL, sev_rank
from .ui_primitives import stamp
from .walker import fmt_ts, iso_to_local

# ═══════════════════════════════════════════════════════════════
# REPORT EXPORTERS (TXT / MD / JSON / CSV / SARIF)
# ═══════════════════════════════════════════════════════════════


def _public(res: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in res.items() if not k.startswith("_")}

def report_to_txt(res: Dict[str, Any], floor: str = "info") -> str:
    out = io.StringIO()
    w = out.write
    w("=" * 72 + "\n")
    w(f"  OFim {__version__} — File Integrity Report\n")
    w(f"  {__website__}  |  generated {stamp()} (local)\n")
    w("=" * 72 + "\n\n")
    sig = res.get("signature") or {}
    w(f"Baseline        : {res.get('baseline')} ({res.get('baseline_path', '-')})\n")
    w(f"Baseline created: {iso_to_local(res.get('baseline_created', ''))}\n")
    w(f"Checked         : {iso_to_local(res.get('checked', ''))}\n")
    w(f"Host            : {res.get('host')}\n")
    w(f"Algorithm       : {res.get('algo')}\n")
    w(f"Roots           : {', '.join(res.get('roots', []))}\n")
    w(f"Signature       : {sig.get('status', '-')} — {sig.get('message', '')}\n")
    w(f"Objects         : {res.get('objects_baseline', 0)} baseline / "
      f"{res.get('objects_current', 0)} current\n")
    w(f"Max severity    : {res.get('max_severity')}\n")
    w(f"Severity floor  : {floor}\n\n")
    w("Change counts:\n")
    for k, v in res.get("counts", {}).items():
        if v:
            w(f"  {k:<12} {v}\n")
    w("\nSeverity counts:\n")
    for s in SEVERITIES:
        w(f"  {s:<12} {res.get('severity_counts', {}).get(s, 0)}\n")
    ch = filter_changes(res, floor)
    w(f"\nChanges ({len(ch)}):\n" + "-" * 72 + "\n")
    for c in ch:
        w(change_summary_line(c) + "\n")
        for ln in describe_change(c):
            w(f"      {ln}\n")
        for h in c.get("rules", []):
            w(f"      ! {h['id']} [{h['severity']}] {h['title']} — {h['why']}\n")
    if not ch:
        w("  (none)\n")
    errs = res.get("scan_errors") or []
    if errs:
        w(f"\nScan errors ({len(errs)}):\n")
        for e in errs:
            w(f"  {e['path']}: {e['error']}\n")
    return out.getvalue()

def _md_escape(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(res: Dict[str, Any], floor: str = "info") -> str:
    out = io.StringIO()
    w = out.write
    sig = res.get("signature") or {}
    w(f"# OFim File Integrity Report — `{res.get('baseline')}`\n\n")
    w(f"*Generated {stamp()} (local) by OFim {__version__} — {__website__}*\n\n")
    w("| Field | Value |\n|---|---|\n")
    for k, v in [("Host", res.get("host")), ("Baseline created", iso_to_local(res.get("baseline_created", ""))),
                 ("Checked", iso_to_local(res.get("checked", ""))), ("Algorithm", res.get("algo")),
                 ("Roots", ", ".join(res.get("roots", []))),
                 ("Signature", f"**{sig.get('status', '-')}** — {sig.get('message', '')}"),
                 ("Objects", f"{res.get('objects_baseline', 0)} → {res.get('objects_current', 0)}"),
                 ("Max severity", f"**{res.get('max_severity')}**"), ("Severity floor", floor)]:
        w(f"| {k} | {_md_escape(v)} |\n")
    w("\n## Totals\n\n| Severity | Count |\n|---|---:|\n")
    for s in SEVERITIES:
        w(f"| {s} | {res.get('severity_counts', {}).get(s, 0)} |\n")
    w("\n| Change type | Count |\n|---|---:|\n")
    for k, v in res.get("counts", {}).items():
        if v:
            w(f"| {k} | {v} |\n")
    ch = filter_changes(res, floor)
    w(f"\n## Changes ({len(ch)})\n\n")
    if ch:
        w("| Severity | Type | Path | Details | Rules |\n|---|---|---|---|---|\n")
        for c in ch:
            det = "<br>".join(_md_escape(x) for x in describe_change(c))
            rules = "<br>".join(_md_escape(f"{h['id']} {h['title']}") for h in c.get("rules", []))
            w(f"| {c['severity']} | {c['kind']} | `{_md_escape(c['path'])}` | {det} | {rules} |\n")
    else:
        w("_No changes at or above the severity floor._\n")
    hits: Dict[str, int] = {}
    for c in ch:
        for h in c.get("rules", []):
            hits[h["id"]] = hits.get(h["id"], 0) + 1
    if hits:
        w("\n## Rule hits\n\n| Rule | Title | Hits |\n|---|---|---:|\n")
        for rid, n in sorted(hits.items()):
            w(f"| {rid} | {_md_escape(RULES[rid][0])} | {n} |\n")
    return out.getvalue()

def report_to_json(res: Dict[str, Any], floor: str = "info") -> str:
    pub = _public(res)
    pub["severity_floor"] = floor
    pub["changes"] = filter_changes(res, floor)
    pub["tool"] = {"name": "OFim", "version": __version__, "website": __website__}
    return json.dumps(pub, indent=2, ensure_ascii=False, default=str)

_CSV_FIELDS = ["severity", "kind", "kinds", "path", "rules", "old_hash", "new_hash",
               "old_size", "new_size", "old_perm", "new_perm", "old_owner", "new_owner",
               "old_mtime", "new_mtime", "old_target", "new_target"]

def report_to_csv(res: Dict[str, Any], floor: str = "info") -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(_CSV_FIELDS)
    for c in filter_changes(res, floor):
        o, n = c.get("old") or {}, c.get("new") or {}
        wr.writerow([
            c["severity"], c["kind"], ";".join(c["kinds"]), c["path"],
            ";".join(h["id"] for h in c.get("rules", [])),
            o.get("hash", ""), n.get("hash", ""), o.get("size", ""), n.get("size", ""),
            o.get("perm", ""), n.get("perm", ""),
            f"{o.get('owner')}:{o.get('group')}" if o else "",
            f"{n.get('owner')}:{n.get('group')}" if n else "",
            fmt_ts(o.get("mtime")) if o else "", fmt_ts(n.get("mtime")) if n else "",
            o.get("target", "") or "", n.get("target", "") or "",
        ])
    return buf.getvalue()

def report_to_sarif(res: Dict[str, Any], floor: str = "info") -> str:
    ch = filter_changes(res, floor)
    rules_meta = [{
        "id": "OFIM-000", "name": "IntegrityChange",
        "shortDescription": {"text": "File system object differs from signed baseline"},
        "defaultConfiguration": {"level": "note"},
    }]
    for rid, (title, sev) in RULES.items():
        rules_meta.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", title.title())[:60],
            "shortDescription": {"text": title},
            "defaultConfiguration": {"level": _SARIF_LEVEL[sev]},
            "properties": {"severity": sev, "tags": ["security", "integrity"]},
        })
    results = []
    sig = res.get("signature") or {}
    if sig.get("status") in ("tampered", "wrong_key"):
        results.append({
            "ruleId": "OFIM-000", "level": "error",
            "message": {"text": f"Baseline signature {sig.get('status')}: {sig.get('message')}"},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": "file://" + str(res.get("baseline_path", ""))}}}],
        })
    for c in ch:
        hits = c.get("rules", [])
        rid = max(hits, key=lambda h: sev_rank(h["severity"]))["id"] if hits else "OFIM-000"
        text = f"{c['kind']}: {c['path']} — " + "; ".join(describe_change(c))
        if hits:
            text += " | " + "; ".join(f"{h['id']} {h['title']}" for h in hits)
        results.append({
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(c["severity"], "note"),
            "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file://" + c["path"]}}}],
            "properties": {"severity": c["severity"], "kinds": c["kinds"],
                           "rules": [h["id"] for h in hits]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OFim", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules_meta}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": res.get("checked")}],
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False, default=str)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt":   (report_to_txt,   ".txt"),
    "md":    (report_to_md,    ".md"),
    "json":  (report_to_json,  ".json"),
    "csv":   (report_to_csv,   ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}

def export_report(res: Dict[str, Any], fmt: str, floor: str = "info") -> str:
    fn, _ = EXPORTERS.get(fmt, EXPORTERS["txt"])
    return fn(res, floor)

def offer_export(res: Dict[str, Any], floor: str = "info") -> None:
    """Format picker → save chooser."""
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    names = list(EXPORTERS)
    for i, n in enumerate(names, 1):
        print(f"  {color(f'[{i}]', C.GREEN)}  {n.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    try:
        key = names[int(fmt) - 1]
    except (ValueError, IndexError):
        key = "txt"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"ofim-{safe_name(str(res.get('baseline')))}-{ts}"
    data = export_report(res, key, floor)
    offer_save(data, base + EXPORTERS[key][1], ask_first=False)
    offer_clipboard(data) if key in ("txt", "md") else None
