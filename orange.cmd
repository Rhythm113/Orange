@echo off
rem Orange - static analyser (Part 1): source code to a YAML test plan
rem Author: Rhythm113
rem
rem The simple way to use Orange on Windows (D58):
rem   - drag a project folder onto this file, or
rem   - double-click it and paste the folder path.
rem It checks the project and opens the report. The first run builds Orange.
rem From a terminal, "orange.cmd scan DIR ..." passes everything on.
setlocal
set "ORANGE_EXE=%~dp0target\release\orange.exe"
if not exist "%ORANGE_EXE%" call "%~dp0dev.cmd" release
if not exist "%ORANGE_EXE%" echo Orange could not be built; see the messages above.& pause & exit /b 1
if not "%~2"=="" "%ORANGE_EXE%" %* & exit /b
if /i "%~1"=="--help" "%ORANGE_EXE%" --help & exit /b
set "ORANGE_DIR="
if not "%~1"=="" set "ORANGE_DIR=%~f1"
if not defined ORANGE_DIR set /p "ORANGE_DIR=Paste the project folder path and press Enter: "
if not defined ORANGE_DIR exit /b 1
set "ORANGE_DIR=%ORANGE_DIR:"=%"
cd /d "%~dp0"
"%ORANGE_EXE%" audit "%ORANGE_DIR%" --open
pause
