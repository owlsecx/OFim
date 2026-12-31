from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import os
import secrets
import shutil
import tempfile
import time

from .baseline_storage import BaselineError, build_baseline, read_baseline, sig_badge, verify_doc, write_baseline
from .colour_design_system import C, color
from .compare_engine import run_check
from .config import CONFIG
from .exports import EXPORTERS
from .hmac_key import key_id
from .rendering import render_result
from .save_clipboard import _write_file
from .ui_primitives import err, info, ok, print_header, section, warn

# ═══════════════════════════════════════════════════════════════
# SELF-TEST DEMO (sandboxed sample tree)
# ═══════════════════════════════════════════════════════════════


_DEMO_FILES: Dict[str, Tuple[str, int]] = {
    "etc/passwd":                       ("root:x:0:0:root:/root:/bin/bash\ndemo:x:1000:1000::/home/demo:/bin/bash\n", 0o644),
    "etc/shadow":                       ("root:*:19000:0:99999:7:::\ndemo:$6$demo$hash:19000:0:99999:7:::\n", 0o640),
    "etc/hosts":                        ("127.0.0.1 localhost\n::1 localhost\n", 0o644),
    "etc/sudoers":                      ("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", 0o440),
    "etc/cron.d/backup":                ("0 3 * * * root /usr/local/bin/backup.sh\n", 0o644),
    "etc/systemd/system/web.service":   ("[Unit]\nDescription=web\n[Service]\nExecStart=/usr/bin/web\n", 0o644),
    "etc/ssh/sshd_config":              ("PermitRootLogin no\nPasswordAuthentication no\n", 0o644),
    "bin/ls":                           ("#!/bin/sh\necho ls-demo\n", 0o755),
    "bin/bash":                         ("#!/bin/sh\necho bash-demo\n", 0o755),
    "usr/bin/tool":                     ("#!/bin/sh\necho tool\n", 0o755),
    "usr/local/bin/backup.sh":          ("#!/bin/sh\ntar czf /backup/etc.tgz /etc\n", 0o750),
    "lib/modules/demo/net.ko":          ("\x7fELF-demo-module\n", 0o644),
    "home/demo/.ssh/authorized_keys":    ("ssh-ed25519 AAAAC3Nza-demo demo@laptop\n", 0o600),
    "home/demo/.bashrc":                 ("alias ll='ls -l'\n", 0o644),
    "var/www/html/index.html":          ("<h1>demo</h1>\n", 0o644),
    "boot/vmlinuz-demo":                ("KERNEL-IMAGE-DEMO\n", 0o644),
    "opt/app/readme.txt":               ("unchanged file\n", 0o644),
}

def _demo_write(root: Path, rel: str, data: str, mode: int) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data, encoding="utf-8")
    os.chmod(p, mode)

def demo_build_tree(root: Path) -> None:
    for rel, (data, mode) in _DEMO_FILES.items():
        _demo_write(root, rel, data, mode)
    try:
        os.symlink("/bin/bash", str(root / "bin" / "sh"))
    except OSError:
        pass
    past = time.time() - 86400 * 30
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            try:
                os.utime(os.path.join(dp, fn), (past, past), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass

def demo_mutate(root: Path) -> List[str]:
    """Apply a set of attacker-like modifications. Returns descriptions."""
    steps: List[str] = []

    def do(desc: str, fn: Any) -> None:
        try:
            fn()
            steps.append(desc)
        except OSError as e:
            steps.append(f"{desc}  (skipped: {e})")

    def backdoor_user() -> None:
        with open(root / "etc/passwd", "a", encoding="utf-8") as f:
            f.write("toor:x:0:0::/root:/bin/bash\n")
    do("append UID-0 user 'toor' to etc/passwd", backdoor_user)

    def sudoers() -> None:
        _demo_write(root, "etc/sudoers.d/99-demo", "demo ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    do("drop etc/sudoers.d/99-demo (NOPASSWD)", sudoers)
    do("make etc/cron.d/backup world-writable (0666)",
       lambda: os.chmod(root / "etc/cron.d/backup", 0o666))
    do("set SUID on usr/bin/tool (4755)", lambda: os.chmod(root / "usr/bin/tool", 0o4755))

    def hidden() -> None:
        _demo_write(root, "bin/.kworker", "# Inert file integrity demo marker\n", 0o755)
    do("add hidden executable bin/.kworker", hidden)

    def keys() -> None:
        with open(root / "home/demo/.ssh/authorized_keys", "a", encoding="utf-8") as f:
            f.write("ssh-rsa AAAAB3Nza-attacker evil@c2\n")
    do("append attacker key to authorized_keys", keys)

    def timestomp() -> None:
        p = root / "bin/ls"
        st = os.stat(p)
        p.write_text("#!/bin/sh\necho trojaned-ls\n", encoding="utf-8")
        os.utime(p, (st.st_atime, st.st_mtime))
    do("trojan bin/ls and restore its old mtime (timestomp)", timestomp)

    def unit() -> None:
        _demo_write(root, "etc/systemd/system/update-helper.service",
                    "[Service]\nExecStart=/bin/.kworker\n", 0o644)
    do("add persistence unit etc/systemd/system/update-helper.service", unit)
    do("remove kernel module lib/modules/demo/net.ko",
       lambda: os.unlink(root / "lib/modules/demo/net.ko"))

    def relink() -> None:
        os.unlink(root / "bin/sh")
        os.symlink("/tmp/.x/sh", str(root / "bin/sh"))
    do("retarget bin/sh → /tmp/.x/sh", relink)

    def webshell() -> None:
        _demo_write(root, "var/www/html/up.php", "Inert file integrity demo marker\n", 0o644)
    do("add simulated web shell var/www/html/up.php", webshell)

    def boot() -> None:
        with open(root / "boot/vmlinuz-demo", "a", encoding="utf-8") as f:
            f.write("patched\n")
    do("patch boot/vmlinuz-demo", boot)
    do("chmod etc/shadow 0644 (readable by all)", lambda: os.chmod(root / "etc/shadow", 0o644))
    return steps

def run_demo(verbose: bool = True, export_dir: Optional[str] = None) -> int:
    """Self-test: build → baseline → mutate → check → tamper test. Sandboxed."""
    tmp = Path(tempfile.mkdtemp(prefix="ofim-demo-"))
    rc = 0
    try:
        tree = tmp / "rootfs"
        bfile = tmp / "demo-baseline.json"
        key = secrets.token_bytes(32)          # ephemeral key — never touches ~/OFim
        print_header("OFim Self-Test Demo")
        info(f"Sandbox: {tmp}")
        demo_build_tree(tree)
        ok(f"Sample tree created ({len(_DEMO_FILES)} files + symlink)")
        doc = build_baseline("demo", [str(tree)], algo=CONFIG["hash_algo"], excludes=[],
                             root_prefix=str(tree), note="self-test")
        if not write_baseline(doc, bfile, key):
            err("Could not write demo baseline."); return 1
        ok(f"Baseline signed ({len(doc['entries'])} objects, {doc['algo']}, HMAC key {key_id(key)})")
        res0, st0, _ = run_check(str(bfile), key=key)
        if res0 and not res0["changes"] and st0 == "valid":
            ok("Clean re-check: 0 changes, signature valid")
        else:
            warn(f"Clean re-check reported {len(res0['changes']) if res0 else '?'} change(s) [{st0}]")
            rc = 1
        section("Mutating sample tree")
        for s in demo_mutate(tree):
            print(f"  │ {color('✎', C.ORANGE)} {s}")
        res, status, msg = run_check(str(bfile), key=key)
        if not res:
            err(msg); return 1
        render_result(res, floor="info", verbose=verbose)
        expect = {"OFIM-001", "OFIM-003", "OFIM-004", "OFIM-006", "OFIM-007",
                  "OFIM-008", "OFIM-011", "OFIM-016", "OFIM-020", "OFIM-021"}
        got = {h["id"] for c in res["changes"] for h in c.get("rules", [])}
        missing = expect - got
        section("Self-test assertions")
        print(f"  │ Expected rule hits : {len(expect)}   detected : {len(expect & got)}")
        if missing:
            err(f"Missing rule hits: {', '.join(sorted(missing))}"); rc = 1
        else:
            ok("All expected detections fired.")
        section("Baseline tamper test")
        try:
            raw = json.loads(bfile.read_text(encoding="utf-8"))
            victim = next(k for k in raw["entries"] if k.endswith("/bin/ls"))
            raw["entries"][victim]["hash"] = "0" * 64
            bfile.write_text(json.dumps(raw), encoding="utf-8")
            tstat, tmsg = verify_doc(read_baseline(bfile), key)
            if tstat == "tampered":
                ok(f"Forged baseline detected: {sig_badge(tstat)} {tmsg}")
            else:
                err(f"Tamper NOT detected ({tstat})"); rc = 1
        except (OSError, ValueError, StopIteration, BaselineError) as e:
            err(f"Tamper test failed to run: {e}"); rc = 1
        if export_dir:
            d = Path(export_dir).expanduser()
            for fmt, (fn, ext) in EXPORTERS.items():
                _write_file(d / f"ofim-demo{ext}", fn(res))
        print()
        if rc == 0:
            ok(color("SELF-TEST PASSED", C.GREEN + C.BOLD))
        else:
            err("SELF-TEST FAILED")
        return rc
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Sandbox removed.")
