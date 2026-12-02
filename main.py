"""نقطة التشغيل الرئيسية لأداة «الحلقة الأضعف» (الموضوع الثالث: تطبيقات الأدوات الخدمية والأمن الرقمي)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.ui.local_server import run_server


def _configure_utf8_stdio() -> None:
    """يضمن عدم حدوث UnicodeEncodeError على طرفيات Windows ذات الترميز الافتراضي cp1252."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main() -> None:
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Weakest Link Security Tool")
    parser.add_argument("--port", type=int, default=None, help="Local port (default: auto/8765)")
    parser.add_argument("--no-browser", action="store_true", help="Run server without opening window")
    args = parser.parse_args()
    run_server(port=args.port, launch_browser=(not args.no_browser))


if __name__ == "__main__":
    main()
