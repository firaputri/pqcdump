@echo off
setlocal
set PQC_DUMP_TOKEN=dev-token-change-me
set PQC_DUMP_DEMO=0
set CRYPTO_INTELLIGENCE_ENABLED=true

set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if exist "%VCVARS%" (
  call "%VCVARS%" >nul
)

if exist "%ProgramFiles%\Wireshark\tshark.exe" (
  set "PATH=%ProgramFiles%\Wireshark;%PATH%"
)

cd /d "%~dp0.."
echo Starting PQC Dump API on http://127.0.0.1:8787 (demo OFF)
cargo run -p pqc-dump-server
