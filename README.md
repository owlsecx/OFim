<h1 align="center">🦉 OFim</h1>

<p align="center"><b>Host File Integrity Monitor</b><br/>
HMAC-signed baselines · SHA-256 / SHA-512 / BLAKE2 · change detection · rules · history · reports</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFim/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** A file-integrity monitor for systems you administer.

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
- **HMAC-signed**, tamper-evident snapshots (`--key-file`); one that was altered, lost its signature or
  was signed with another key is reported and ends with exit code 3
- **Compare** — added / removed / modified / moved + metadata changes; says what could not be read,
  has no hash or was left out
- **Suspicious-change rule engine** with severity
- **Change-history journal**, **posture audit** of a snapshot
- **Baseline operations** — accept, archive, re-sign, inspect
- Single-file tools, directory walker with limits
- **Exports** — TXT / Markdown / JSON / CSV / SARIF / HTML, `--fail-on` CI gate
- Interactive menu-driven TUI and a non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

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
OFim --demo                                  # self-test in a temporary folder
OFim init                                    # signed baseline of the configured paths
OFim init -n web -p /var/www -p /etc/nginx --hash-algo blake2b
OFim check                                   # compare the system with it
OFim check -n web -o report.html --fail-on high
OFim check --accept                          # after a review; with --kind / --filter only the chosen ones
OFim baselines --verify                      # signatures of all baselines
OFim posture --live                          # SUID, world-writable, capabilities …
OFim hash /usr/bin/sudo --expect HEX
OFim history --limit 20
OFim --key-file /mnt/usb/ofim.key check      # key kept away from this computer
```

Exit codes: 0 fine, 1 error, 2 `--fail-on` reached (default: high) or wrong option, 3 the baseline cannot be
trusted. `OFim COMMAND --help` lists the options of every command (`init`, `check`, `paths`, `baselines`, `verify`,
`posture`, `hash`, `history`, `rules`, `demo`).

## 🗂️ Project layout

A Python package (`ofim/`): `identity_constants`, `colour_design_system`,
`session_state`, `banner`, `ui_primitives`, `config`, `severity_model`,
`owner_group`, `hashing_engine`, `walker`, `hmac_key`, `baseline_storage`,
`rule_engine`, `compare_engine`, `posture_audit`, `history_journal`,
`change_desc`, `rendering`, `exports`, `save_clipboard`, `baseline_ops`,
`single_file_tools`, `htmlkit`, `interrupt`, `demo_selftest`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFim/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
