@echo off
setlocal
cd /d "%~dp0"
title TracePi
if not exist "node_modules\@earendil-works\pi-coding-agent" (
  call npm.cmd ci --omit=dev --ignore-scripts --no-audit --no-fund
  if errorlevel 1 goto fail
)
if not exist "node_modules\electron\dist\electron.exe" (
  if exist "node_modules\electron\install.js" node "node_modules\electron\install.js"
)
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv
  if errorlevel 1 goto fail
)
.venv\Scripts\python.exe -I -c "import pefile,frida,capstone,ziglang,tkinter" >nul 2>&1
if errorlevel 1 (
  .venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
  if errorlevel 1 goto fail
)
node start.mjs
if not errorlevel 1 exit /b 0
:fail
echo Please check Node.js 22.19+ and Python 3.12, then retry.
pause
exit /b 1
