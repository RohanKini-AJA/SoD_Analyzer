@echo off
setlocal EnableExtensions EnableDelayedExpansion
title SoD Analyzer
REM ===========================================================================
REM  SoD Analyzer (ajalabs.ai) - double-click to open.
REM
REM  Nothing needs to be installed: no Python, Node.js or VS Code.
REM  The app is a local web page, so it only needs a web browser:
REM    1. Microsoft Edge  (built into Windows 10 and 11)
REM    2. Google Chrome
REM    3. otherwise the computer's default web browser
REM  Edge / Chrome open it in its own window (no tabs or address bar).
REM  Everything runs on this computer - no data is uploaded.
REM
REM  Troubleshooting: run   "Open SoD Analyzer.bat" /check
REM  to see which browser and address would be used, without opening anything.
REM ===========================================================================

cd /d "%~dp0"

REM --- the app's own files must sit next to this launcher
for %%F in ("index.html" "app.js" "engine.js" "data\bundle.js" "vendor\xlsx.full.min.js") do (
  if not exist "%%~F" goto :missing
)

REM --- file:/// address of index.html  (backslashes to slashes, spaces to %20)
set "APPURL=%~dp0index.html"
set "APPURL=!APPURL:\=/!"
set "APPURL=!APPURL: =%%20!"
set "APPURL=file:///!APPURL!"

REM --- find a browser: Edge first, then Chrome (machine-wide or per-user installs)
set "BROWSER="
for %%P in (
  "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
  "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"
  "%LocalAppData%\Microsoft\Edge\Application\msedge.exe"
  "%ProgramFiles%\Google\Chrome\Application\chrome.exe"
  "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
  "%LocalAppData%\Google\Chrome\Application\chrome.exe"
) do (
  if not defined BROWSER if exist "%%~P" set "BROWSER=%%~P"
)

if /i "%~1"=="/check" (
  echo App file : %~dp0index.html
  echo Address  : !APPURL!
  if defined BROWSER (echo Browser  : !BROWSER!) else (echo Browser  : default web browser ^(Edge / Chrome not found^))
  exit /b 0
)

if defined BROWSER (
  start "" "!BROWSER!" --app="!APPURL!" --start-maximized
) else (
  REM no Edge or Chrome: hand the page to Windows' default web browser
  start "" "%~dp0index.html"
)
exit /b 0

:missing
echo.
echo   SoD Analyzer could not find its files next to this launcher.
echo.
echo   If you opened it from inside a .zip file:
echo     1. Right-click the .zip file and choose "Extract All..."
echo     2. Open the extracted folder
echo     3. Double-click "Open SoD Analyzer.bat"
echo.
echo   Keep this launcher in the same folder as index.html, app.js,
echo   engine.js and the "data" and "vendor" folders.
echo.
pause
exit /b 1
