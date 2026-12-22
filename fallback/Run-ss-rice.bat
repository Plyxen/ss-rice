@echo off
rem Double-click launcher for ss-rice. Asks for administrator rights, then runs the scan.
rem Every step works with the left mouse button alone: no typing and no right click.
setlocal
set "SSC_BAT=%~f0"
set "SSC_PS1=%~dp0ss-rice.ps1"
if exist "%SSC_PS1%" goto :found
echo.
echo ss-rice.ps1 was not found next to this file.
echo.
echo This happens when Run-ss-rice.bat is started from inside the zip:
echo the archive program unpacks only this one file.
echo.
echo Unpack the whole zip first with "Extract all" or "Extract to",
echo then start Run-ss-rice.bat from the unpacked folder.
echo.
echo Close this window with the X in its corner, or press any key.
pause >nul
exit /b 1

:found
fltmc >nul 2>&1
if not errorlevel 1 goto :run
echo Requesting administrator rights...
powershell -NoProfile -Command "try { Start-Process -FilePath $env:SSC_BAT -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
if not errorlevel 1 exit /b
echo.
echo Administrator rights were not given. The scan runs without them and skips some checks.
echo.

:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%SSC_PS1%" %*
echo.
echo Finished. Close this window with the X in its corner, or press any key.
pause >nul
