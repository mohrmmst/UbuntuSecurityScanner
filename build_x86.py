"""Build a Windows x86 folder from a 32-bit Python environment."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
if sys.platform != "win32" or struct.calcsize("P") != 4:
    raise SystemExit("Run this script with a 32-bit Windows Python interpreter.")
for path in (root / "assets" / "icon.ico", root / "assets" / "fonts", root / "report" / "templates"):
    if not path.exists():
        raise SystemExit(f"Missing build resource: {path}")
with tempfile.TemporaryDirectory(prefix="linguard-icon-") as temp:
    # Some PyInstaller releases mishandle apostrophes in icon paths in generated specs.
    icon = Path(temp) / "icon.ico"
    shutil.copy2(root / "assets" / "icon.ico", icon)
    args = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--noupx", "--onedir", "--windowed",
            "--name", "UbuntuSecurityScanner-x86", "--distpath", str(root / "dist_x86"),
            "--workpath", str(root / "build_x86"), "--specpath", str(root / "build_x86"),
            "--icon", str(icon), "--add-data", str(root / "assets" / "fonts") + os.pathsep + "assets/fonts",
            "--add-data", str(root / "report" / "templates") + os.pathsep + "report/templates",
            "--collect-all", "customtkinter", "--hidden-import", "jinja2", str(root / "main.py")]
    subprocess.run(args, cwd=root, check=True)
print("Build complete:", root / "dist_x86" / "UbuntuSecurityScanner-x86" / "UbuntuSecurityScanner-x86.exe")
