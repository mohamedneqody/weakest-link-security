@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================
echo   Weakest Link ^| أداة «الحلقة الأضعف» لتأمين استرداد الحسابات
echo ============================================================

if exist "dist\WeakestLink\WeakestLink.exe" (
    echo [1] تشغيل الحزمة التنفيذية المستقلة WeakestLink.exe ...
    "dist\WeakestLink\WeakestLink.exe"
    goto :eof
)

if exist ".venv\Scripts\python.exe" (
    echo [2] تشغيل من البيئة الافتراضية الجاهزة للمشروع ...
    ".venv\Scripts\python.exe" -X utf8 main.py
    goto :eof
)

where python >nul 2>nul
if %errorlevel% equ 0 (
    echo [3] أول تشغيل من المصدر: جاري إعداد البيئة الافتراضية تلقائياً ...
    python -m venv .venv
    if exist ".venv\Scripts\pip.exe" (
        ".venv\Scripts\pip.exe" install --quiet -r requirements.txt
        ".venv\Scripts\python.exe" -X utf8 main.py
        goto :eof
    )
    python -X utf8 main.py
    goto :eof
)

echo [4] لم يتم العثور على Python — سيتم فتح نسخة المتصفح المستقلة مباشرةً!
if exist "docs\index.html" (
    start "" "docs\index.html"
) else (
    start "" "src\ui\static\index.html"
)
