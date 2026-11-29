<div align="center">

# 🛡️ Ubuntu Security Scanner

**Security visibility for Ubuntu and Debian servers**  
**نگاهی روشن به وضعیت امنیت سرورهای اوبونتو و دبیان**

![Windows](https://img.shields.io/badge/Windows-x86%20%7C%20x64-2575c7?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.11-3776ab?style=flat-square)
![Reports](https://img.shields.io/badge/Reports-HTML%20%2B%20JSON-118a76?style=flat-square)

![LinGuard interface animation](docs/images/scanner-demo.gif)

[English](README.md) · [فارسی](README.fa.md) · [Sample report / گزارش نمونه](docs/sample-report.html)

</div>

## English

Ubuntu Security Scanner is a Windows desktop application for reviewing the security configuration of Ubuntu and Debian servers over SSH. It runs a collection of checks, presents findings and a weighted score, and generates HTML and JSON reports.

### A closer look

![Scanner interface](docs/images/scanner-en.png)

**Example HTML report**

![Security report](docs/images/report.png)

The screenshot shows the application's scan panel. The animation is made from the application screenshot; it is a visual preview, not a recording of a scan. The [sample HTML report](docs/sample-report.html) was generated from synthetic findings and contains no real server data.

### Features

- SSH connection using a password or supported private key.
- Checks covering updates, accounts, SSH, network, filesystems, audit, AppArmor, services, cryptography, containers, and related tools.
- Weighted results with pass, warning, fail, informational, and not-applicable statuses.
- HTML and JSON report generation, with details and recommendations where available.
- Five colour themes, each with light and dark modes; bundled Pinar fonts.
- Persian interface with a partial English interface. Some scan messages and findings remain in Persian.

### Run a packaged build

On Windows, launch `UbuntuSecurityScanner-x86.exe` from the 32-bit build directory, or `UbuntuSecurityScanner-x64.exe` from the 64-bit directory. **Keep the complete build folder**, including `_internal`, alongside the executable. A 32-bit build can run on 32-bit Windows or on Windows with 32-bit application support. Download the 32-bit or 64-bit archive from the repository Releases page.

### Run from source

Requires Windows, Python 3.11 and a working Tk installation. From a PowerShell terminal in the project directory:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Enter the server address, SSH port and username, then a password or key path. Connect, start a scan, and open the generated report when it completes. The program creates an `UbuntuSecurityReports` folder beside the executable or in the working directory when run from source.

### Build a 32-bit executable

PyInstaller uses the architecture of the Python interpreter running it. Install **32-bit Python 3.11**, create a clean 32-bit virtual environment and run:

```powershell
py -3.11-32 -m venv .venv-x86
.\.venv-x86\Scripts\python.exe -m pip install -r requirements-x86.txt
.\.venv-x86\Scripts\python.exe build_x86.py
```

The resulting folder is `dist_x86/UbuntuSecurityScanner-x86`. The build script rejects a 64-bit interpreter. The supplied Pinar fonts must be present in `assets/fonts`.

### Security and limitations

- Scan only systems you are authorised to assess. Review any commands and permissions before use.
- The current SSH implementation automatically accepts unknown host keys; verify the server and network independently before entering credentials. This behaviour does not protect against a first-connection impersonation attack.
- The score is a checklist summary, not a security certification or proof that a host is secure. Review evidence and recommendations manually.
- The application attempts checks over SSH; access to some information depends on the remote account and sudo configuration. Results may be incomplete.
- The sample report is synthetic. Do not publish real reports, host addresses, keys, credentials, `known_hosts`, logs, or virtual environments without reviewing them.
- The repository currently contains local build artifacts and historical copies; review its full Git history and font redistribution rights before publishing it.

### Project structure

```text
main.py                 Desktop application entry point
ui/                     Windows interface and themes
checks/                 Server security checks
scanner_engine.py       Scan orchestration
ssh_manager.py          SSH connection and remote commands
report/                 HTML and JSON report generation
utils/                  Scoring helpers
assets/                 Application icon and fonts
docs/                   Screenshots and synthetic report
```
