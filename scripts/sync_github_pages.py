"""مزامنة ملفات الواجهة إلى مجلد docs/ ليعمل المشروع مباشرةً كاستضافة حية على GitHub Pages."""

from __future__ import annotations

from pathlib import Path
import shutil


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    static_dir = root / "src" / "ui" / "static"
    docs_dir = root / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)

    for item in static_dir.iterdir():
        if item.is_file():
            shutil.copy2(item, docs_dir / item.name)

    (docs_dir / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Synced static web app to {docs_dir} for GitHub Pages hosting.")


if __name__ == "__main__":
    main()
