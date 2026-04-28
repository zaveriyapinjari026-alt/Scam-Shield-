@echo off
echo ============================================
echo    ScamShield India - Auto Setup & Run
echo ============================================
echo.

echo [1/3] Installing pip if missing...
python -m ensurepip --upgrade 2>nul
py -m ensurepip --upgrade 2>nul

echo.
echo [2/3] Installing required packages...
python -m pip install flask PyMySQL werkzeug flask-cors 2>nul
IF %ERRORLEVEL% NEQ 0 (
    py -m pip install flask PyMySQL werkzeug flask-cors 2>nul
)
pip install flask PyMySQL werkzeug flask-cors 2>nul

echo.
echo [3/3] Starting ScamShield...
echo.
echo ============================================
echo   Open browser: http://localhost:5000
echo   Admin panel:  http://localhost:5000/admin
echo   Press Ctrl+C to stop
echo ============================================
echo.

python app.py
IF %ERRORLEVEL% NEQ 0 (
    py app.py
)

pause
