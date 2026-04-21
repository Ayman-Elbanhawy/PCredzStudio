@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem ============================================================================
rem PCredz Studio bootstrap launcher
rem Copyright (c) Ayman Elbanhawy - SoftwareMile.com
rem Public GitHub launcher for the Windows desktop build.
rem ============================================================================

set "APP_NAME=PCredz Studio"
set "APP_ROOT=%~dp0"
if "%APP_ROOT:~-1%"=="\" set "APP_ROOT=%APP_ROOT:~0,-1%"
set "APP_SOURCE=%APP_ROOT%\pcredz_studio"
set "APP_VENV=%APP_ROOT%\.venv"
set "PYTHON_EXE=%APP_VENV%\Scripts\python.exe"
set "PIP_INDEX_URL=https://pypi.org/simple"
set "READY_MARKER=%APP_VENV%\.studio-ready"
set "DOWNLOAD_ROOT=%APP_ROOT%\.downloads"
set "NPCAP_URL=https://npcap.com/dist/npcap-latest.exe"
if not defined NPCAP_INSTALLER set "NPCAP_INSTALLER=%DOWNLOAD_ROOT%\npcap-latest.exe"

cd /d "%APP_ROOT%"

echo [%APP_NAME%] Working folder: %APP_ROOT%
echo [%APP_NAME%] Python environment: %APP_VENV%
echo [%APP_NAME%] Optional live-capture dependency: Npcap
echo [%APP_NAME%] Support: Github@Softwaremile.com

where py >nul 2>nul
if errorlevel 1 (
    echo Python launcher was not found.
    echo Install Python 3.11 or newer from https://www.python.org/downloads/windows/
    pause
    exit /b 1
)

if not exist "%APP_VENV%" (
    echo [%APP_NAME%] Creating virtual environment...
    py -3.11 -m venv "%APP_VENV%"
    if errorlevel 1 (
        py -3 -m venv "%APP_VENV%"
        if errorlevel 1 (
            echo Failed to create the virtual environment.
            pause
            exit /b 1
        )
    )
)

if not exist "%PYTHON_EXE%" (
    echo Virtual environment python executable was not found: %PYTHON_EXE%
    pause
    exit /b 1
)

if not exist "%DOWNLOAD_ROOT%" mkdir "%DOWNLOAD_ROOT%"

echo [%APP_NAME%] Upgrading packaging tools...
"%PYTHON_EXE%" -m pip install --index-url "%PIP_INDEX_URL%" --upgrade pip setuptools wheel
if errorlevel 1 (
    echo Failed to upgrade Python packaging tools.
    pause
    exit /b 1
)

if not exist "%READY_MARKER%" (
    echo [%APP_NAME%] Installing desktop dependencies...
    "%PYTHON_EXE%" -m pip install --index-url "%PIP_INDEX_URL%" -r "%APP_ROOT%\requirements-studio.txt"
    if errorlevel 1 (
        echo Failed to install Python dependencies.
        pause
        exit /b 1
    )
    "%PYTHON_EXE%" -m compileall "%APP_SOURCE%"
    > "%READY_MARKER%" echo ready
)

echo [%APP_NAME%] Checking Npcap for live capture support...
where NpcapHelper.exe >nul 2>nul
if errorlevel 1 (
    if not exist "%NPCAP_INSTALLER%" (
        echo [%APP_NAME%] Downloading Npcap installer...
        powershell -NoProfile -ExecutionPolicy Bypass -Command ^
          "Invoke-WebRequest -Uri '%NPCAP_URL%' -OutFile '%NPCAP_INSTALLER%'"
    )
    if exist "%NPCAP_INSTALLER%" (
        echo [%APP_NAME%] Npcap was not detected. Launching the installer for optional live-capture support...
        echo [%APP_NAME%] You can close the installer if you only plan to analyze saved PCAP files.
        start "" "%NPCAP_INSTALLER%"
    ) else (
        echo [%APP_NAME%] Npcap download failed. File and directory analysis will still work without it.
    )
)

echo [%APP_NAME%] Starting desktop application...
start "%APP_NAME%" "%PYTHON_EXE%" -m pcredz_studio

exit /b 0
