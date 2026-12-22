@echo off
setlocal

set "GHAC_SCRIPT=%~dp0GHAC-Windows-Diagnostic-Collector-v2.10.5.ps1"

if not exist "%GHAC_SCRIPT%" (
    echo.
    echo ERROR: The GHAC PowerShell script was not found.
    echo.
    echo Expected file:
    echo "%GHAC_SCRIPT%"
    echo.
    echo Keep this launcher in the same folder as:
    echo GHAC-Windows-Diagnostic-Collector-v2.10.5.ps1
    echo.
    if "%~1"=="" pause
    exit /b 2
)

set "GHAC_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "GHAC_POWERSHELL=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

if not exist "%GHAC_POWERSHELL%" (
    echo.
    echo ERROR: 64-bit Windows PowerShell could not be found.
    echo Expected executable:
    echo "%GHAC_POWERSHELL%"
    echo.
    if "%~1"=="" pause
    exit /b 3
)

pushd "%~dp0" >nul
"%GHAC_POWERSHELL%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%GHAC_SCRIPT%" %*
set "GHAC_EXIT_CODE=%ERRORLEVEL%"
popd >nul

if not "%GHAC_EXIT_CODE%"=="0" (
    echo.
    echo GHAC finished with exit code %GHAC_EXIT_CODE%.
    echo.
    if "%~1"=="" pause
)

exit /b %GHAC_EXIT_CODE%
