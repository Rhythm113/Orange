@echo off
rem Orange - static analyser (Part 1): source code to a YAML test plan
rem Author: Rhythm113
rem
rem The developer commands on Windows, one word each (D59):
rem   dev            the same as "dev check"
rem   dev fix        format the code and rewrite the generated schema
rem   dev check      every CI stage, exactly as ci/ci.sh runs them
rem   dev quick      format, lint and tests only
rem   dev proofs     the live proofs; needs Docker Desktop running
rem   dev release    build the orange.exe that orange.cmd uses
rem It finds Rust and Git Bash by itself.
setlocal
cd /d "%~dp0"
if not defined CARGO_HOME if exist "F:\rust\cargo\bin\cargo.exe" set "CARGO_HOME=F:\rust\cargo"
if not defined RUSTUP_HOME if exist "F:\rust\rustup" set "RUSTUP_HOME=F:\rust\rustup"
if defined CARGO_HOME set "PATH=%CARGO_HOME%\bin;%PATH%"
set "GIT_BASH=%ProgramFiles%\Git\bin\bash.exe"
if not exist "%GIT_BASH%" set "GIT_BASH=bash"
set "TASK=%~1"
if not defined TASK set "TASK=check"
if /i "%TASK%"=="release" cargo build --release --locked -p orange-cli & exit /b
if /i "%TASK%"=="fix" cargo fmt --all && cargo run -q -p orange-cli -- schema --out schemas/orange-plan.schema.json & exit /b
if /i "%TASK%"=="check" "%GIT_BASH%" ci/ci.sh all & exit /b
if /i "%TASK%"=="quick" "%GIT_BASH%" ci/ci.sh fmt lint test & exit /b
if /i "%TASK%"=="proofs" "%GIT_BASH%" ci/ci.sh proofs & exit /b
echo Unknown task "%TASK%". Use: fix, check, quick, proofs or release.
exit /b 1
