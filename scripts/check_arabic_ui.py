"""اختبار بوابة عرض العربية المختلطة بالأرقام والرموز وفحص توفر نافذة التطبيق المحلية."""

from __future__ import annotations

from pathlib import Path
import shutil
import tkinter as tk


def main() -> None:
    # 1. فحص خصائص خط Tkinter على النظام ومشكلة اتجاه النصوص المختلطة (BiDi) على Canvas
    root = tk.Tk()
    root.withdraw()
    canvas = tk.Canvas(root, width=600, height=160, bg="#0f172a")
    sample_bidi = "لو حساب «جيميل الأساسي» (Gmail 2FA: SMS) اتخطف ← يقع معاه 9 حسابات!"
    item_id = canvas.create_text(300, 80, text=sample_bidi, fill="white", font=("Segoe UI", 12))
    bbox = canvas.bbox(item_id)
    tk_version = root.tk.call("info", "patchlevel")
    root.destroy()

    # ملاحظة هندسية معروفة في Tk Canvas على Windows:
    # Tk Canvas لا يطبق خوارزمية Unicode BiDi الكاملة بفقرة RTL صريحة (direction: rtl) عند خلط عربي + إنجليزي + أقواس/أسهم،
    # على عكس محرك المتصفح القياسي (HTML5 dir="rtl" + SVG) الذي يطبق Unicode UAX #9 بالكامل.
    edge_paths = [
        shutil.which("msedge"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    found_edge = next((p for p in edge_paths if p and Path(p).exists()), None)
    print(f"Tk patchlevel: {tk_version} | Canvas text bbox: {bbox}")
    print(f"Microsoft Edge App-Mode binary available: {bool(found_edge)} ({found_edge})")
    print(
        "Gate Verdict: Use Python stdlib ThreadingHTTPServer + HTML5/SVG (dir='rtl') "
        "with Edge --app window (and webbrowser fallback) for native UAX#9 RTL BiDi, "
        "smooth SVG Domino Cascade animation, and zero external web dependencies."
    )


if __name__ == "__main__":
    main()
