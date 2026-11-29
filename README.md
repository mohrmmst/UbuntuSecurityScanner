<div align="center">

# 🛡️ Ubuntu Security Scanner

**Security visibility for Ubuntu and Debian servers**

[English](https://github.com/mohrmmst/UbuntuSecurityScanner/blob/main/README.md) · [فارسی](https://github.com/mohrmmst/UbuntuSecurityScanner/blob/main/README.fa.md) · [Downloads](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/tag/v1.0)

</div>

## Overview

Ubuntu Security Scanner is a Windows desktop application that checks the security configuration of Ubuntu and Debian servers over SSH. It organises findings, calculates a weighted checklist score, and produces HTML and JSON reports.

## Screenshots

**Application interface**

![Full English interface](docs/images/scanner-en.png)

**Example report**

![Example security report](docs/images/report.png)

The repository also includes a [synthetic HTML report source](https://github.com/mohrmmst/UbuntuSecurityScanner/blob/main/docs/sample-report.html); download it and open it locally to view it as a web page.

## Features

- Connect via SSH with a password or supported private key.
- Review updates, users, SSH, network, filesystems, audit, services, encryption and containers.
- Inspect pass, warning, fail, informational and not-applicable findings, with evidence and recommendations where available.
- Generate HTML and JSON reports.
- Choose from five colour themes with light and dark modes.
- Persian interface and a **partial** English translation; some scan messages and findings remain in Persian.

## Scoring method

The score is a project-defined weighted checklist, not a certified implementation of CIS, NIST, or another named benchmark. For each result with a positive weight, PASS earns 100% of its weight, WARNING earns 50%, and FAIL earns zero; INFO and NA are excluded from both the earned and possible totals. The result is `round(100 × earned weight / possible weight)`, bounded to 1–100; if no eligible checks exist, it is 1. The weights are assigned by the project and the thresholds are: 90–100 Excellent, 75–89 Good, 60–74 Needs Attention, 40–59 Weak and 1–39 Critical. The number is not a probability of compromise or a compliance certification; missing access and incomplete evidence can affect the results. See [`utils/scoring.py`](utils/scoring.py) and the check implementations for the exact rules.

## Download and run

Download a ZIP from the [v1.0 Releases page](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/tag/v1.0):

- [Windows 32-bit](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/download/v1.0/UbuntuSecurityScanner-v1.0-win32.zip)
- [Windows 64-bit](https://github.com/mohrmmst/UbuntuSecurityScanner/releases/download/v1.0/UbuntuSecurityScanner-v1.0-win64.zip)

Extract the entire ZIP and run the executable inside. Keep its `_internal` folder alongside it. Choose the 32-bit build for 32-bit Windows; the 32-bit build also runs on Windows with 32-bit application support.

## Run from source

Requires Windows, Python 3.11 and Tk. In PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Enter the host, SSH port and username, then a password or private key. Connect, start a scan and open the report after it finishes. Reports are written to `UbuntuSecurityReports` beside the executable or in the source working directory.

## Build the 32-bit executable

Install 32-bit Python 3.11, then run:

```powershell
py -3.11-32 -m venv .venv-x86
.\.venv-x86\Scripts\python.exe -m pip install -r requirements-x86.txt
.\.venv-x86\Scripts\python.exe build_x86.py
```

The complete output folder is `dist_x86/UbuntuSecurityScanner-x86`. The build script requires 32-bit Python and uses the icon and fonts in `assets`.

## Security and limitations

- Scan only servers you are authorised to assess. Some checks require suitable remote account and sudo permissions.
- The current SSH client automatically accepts unknown host keys; independently verify the server and network before entering credentials.
- The score is a checklist summary, not a security certification or proof of security. Review findings and evidence manually.
- Scan reports can contain sensitive host information. Review them before sharing.
- The 32-bit executable has been tested for startup on 64-bit Windows; it has not yet been tested on a native 32-bit installation.

## Project layout

| Path | Purpose |
| --- | --- |
| `main.py`, `ui/` | Application entry point and interface |
| `checks/`, `scanner_engine.py` | Checks and scan orchestration |
| `ssh_manager.py` | SSH connections and commands |
| `report/`, `utils/` | Reports and scoring |
| `assets/`, `docs/` | Fonts, icon, screenshots and example report |
