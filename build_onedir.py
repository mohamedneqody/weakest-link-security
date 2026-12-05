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

    weights_src = root / "src" / "core" / "trained_ml_weights.json"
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
    ]
    if weights_src.is_file():
        cmd.extend(["--add-data", f"{weights_src}{sep}src/core"])
    lean_exe = root / "lean_kernel" / ".lake" / "build" / "bin" / "weakest_link_verifier.exe"
    if lean_exe.is_file():
        cmd.extend(["--add-binary", f"{lean_exe}{sep}lean_kernel"])

    cmd.append(str(root / "main.py"))
    print("جاري بناء حزمة --onedir المستقلة...")
    subprocess.run(cmd, cwd=str(root), check=True)
    exe_path = root / "dist" / "WeakestLink" / "WeakestLink.exe"
    print(f"اكتمل البناء بنجاح: {exe_path}")


if __name__ == "__main__":
    main()
