"""سكريبت بناء الحزمة المستقلة بنمط --onedir عبر PyInstaller على نظام Windows.

يُفضّل --onedir على --onefile لتقليل الإنذارات الكاذبة لمضادات الفيروسات على أجهزة الكلية وتسريع الإقلاع.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


def main() -> None:
    root = Path(__file__).resolve().parent
    static_src = root / "src" / "ui" / "static"
    sep = ";" if sys.platform.startswith("win") else ":"
    add_data_arg = f"{static_src}{sep}src/ui/static"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--name",
        "WeakestLink",
        "--add-data",
        add_data_arg,
        str(root / "main.py"),
    ]
    print("جاري بناء حزمة --onedir المستقلة...")
    subprocess.run(cmd, cwd=str(root), check=True)
    exe_path = root / "dist" / "WeakestLink" / "WeakestLink.exe"
    print(f"اكتمل البناء بنجاح: {exe_path}")


if __name__ == "__main__":
    main()
