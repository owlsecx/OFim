<h1 align="center">🦉 OFim</h1>

<p align="center"><b>Host File Integrity Monitor</b><br/>
HMAC-signed baselines · SHA-256 / SHA-512 / BLAKE2 · change detection · rules · history · reports</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFim/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — A file-integrity monitor for systems you administer. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OFim is a host file-integrity monitor. It builds a baseline snapshot of a
filesystem tree — size, mode, owner/group, mtime and a content hash (SHA-256 /
SHA-512 / BLAKE2) per file — and signs the snapshot with HMAC so it is
tamper-evident. It then compares the live tree against a baseline to detect
added, removed, modified and moved files and metadata changes, runs a
suspicious-change rule engine (e.g. a new setuid binary, a changed authorized_keys),
keeps a change-history journal, runs a posture audit on a snapshot, and exports
TXT / Markdown / JSON / CSV / SARIF reports.

## 💭 Why I built this

Tripwire/AIDE are great but heavy to set up. I wanted a single dependency-free
script that takes a signed baseline of a directory, tells me exactly what changed
since — with severity, not just a diff — and flags the changes that actually
matter (new setuid, world-writable config, modified `authorized_keys`), with the
baseline HMAC-signed so a tamperer can't quietly rewrite it.

## ✨ Features

- **Baseline snapshots** — size, mode, owner/group, mtime, content hash
- **Hashing** — SHA-256 / SHA-512 / BLAKE2 (`--hash-algo`)
- **HMAC-signed**, tamper-evident snapshots (`--key-file`)
- **Compare** — added / removed / modified / moved + metadata changes
- **Suspicious-change rule engine** with severity
- **Change-history journal**, **posture audit** of a snapshot
- **Baseline operations** — accept, archive, re-sign, inspect
- Single-file tools, directory walker with limits
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- Interactive menu-driven TUI and a non-interactive CLI
  (`--add`, `--verify`, `--accept`, `--expect`)

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OFim.git
cd OFim
pip install .          # installs the `OFim` command
# or: python3 -m ofim
```

## 🚀 Usage

```bash
OFim                                         # interactive menu
OFim --demo                                  # sandboxed sample tree
OFim --add /etc --key-file ~/.ofim.key       # build a signed baseline
OFim --verify /etc --key-file ~/.ofim.key    # compare live tree vs baseline
OFim --verify /etc --format sarif --fail-on high
OFim --add /etc --hash-algo sha512 | --accept | --version
```

## 🗂️ Project layout

A Python package (`ofim/`): `identity_constants`, `colour_design_system`,
`session_state`, `banner`, `ui_primitives`, `config`, `severity_model`,
`owner_group`, `hashing_engine`, `walker`, `hmac_key`, `baseline_storage`,
`rule_engine`, `compare_engine`, `posture_audit`, `history_journal`,
`change_desc`, `rendering`, `exports`, `save_clipboard`, `baseline_ops`,
`single_file_tools`, `demo_selftest`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFim/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
