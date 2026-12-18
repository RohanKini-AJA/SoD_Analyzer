@echo off
REM Re-packs the Excel files in the folder above this one into data\bundle.js, then opens the app.
cd /d "%~dp0"
node tools\build_data.js ".."
if errorlevel 1 (
  echo.
  echo Could not update the data. Node.js is needed for this step: https://nodejs.org
  pause
  exit /b 1
)
call "Open SoD Analyzer.bat"
