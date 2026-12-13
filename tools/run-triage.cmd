@echo off
rem ==========================================================================
rem run-triage.cmd - wrapper for agent-triage.ps1 (ASCII only on purpose:
rem cmd.exe decodes .bat/.cmd in the OEM codepage, so non-ASCII text breaks it)
rem
rem Why a wrapper: agent-triage.ps1 contains Chinese and MUST stay UTF-8 with
rem BOM. If it gets re-saved as ANSI, Windows PowerShell 5.1 mis-decodes it and
rem reports bogus parser errors. This wrapper sets codepage 65001 and calls
rem powershell -File, which is the reliable path.
rem
rem Usage:
rem   run-triage.cmd <agent.exe> [host:port]
rem   run-triage.cmd C:\Users\me\Desktop\agent.x64.exe 1q.l.cd:8443
rem ==========================================================================
chcp 65001 >nul
setlocal
set "SCRIPT=%~dp0agent-triage.ps1"

if not exist "%SCRIPT%" (
    echo [x] agent-triage.ps1 not found next to this file.
    exit /b 2
)
if "%~1"=="" (
    echo Usage: run-triage.cmd ^<agent.exe^> [host:port]
    echo   e.g. run-triage.cmd C:\Users\me\Desktop\agent.x64.exe 1q.l.cd:8443
    exit /b 2
)

if "%~2"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -AgentPath "%~1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -AgentPath "%~1" -Callback "%~2"
)
endlocal
