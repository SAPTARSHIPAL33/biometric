@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "DLL_SRC=%SCRIPT_DIR%build\Release\BiometricUnlockProvider.dll"
set "DLL_DEST=%SystemRoot%\System32\BiometricUnlockProvider.dll"
set "REG_FILE=%SCRIPT_DIR%register.reg"

echo -- Biometric Unlock: Credential Provider Deploy --

:: 1. Verify Administrator privileges
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click deploy.bat and choose "Run as administrator".
    pause
    exit /b 1
)

:: 2. Verify compiled 64-bit DLL exists
if not exist "%DLL_SRC%" (
    echo [ERROR] Compiled DLL not found at:
    echo         "%DLL_SRC%"
    echo         Build it first with: cmake -B build -A x64 ^&^& cmake --build build --config Release
    pause
    exit /b 1
)

:: 3. Copy DLL into System32
echo [INFO] Copying BiometricUnlockProvider.dll to "%DLL_DEST%"...
copy /Y "%DLL_SRC%" "%DLL_DEST%"
if %errorlevel% neq 0 (
    echo [ERROR] Failed to copy DLL to System32.
    pause
    exit /b 1
)

:: 4. Apply 64-bit registry registration
echo [INFO] Importing "%REG_FILE%" (64-bit registry)...
reg import "%REG_FILE%" /reg:64
if %errorlevel% neq 0 (
    echo [ERROR] Failed to import register.reg.
    pause
    exit /b 1
)

:: 5. Warn if ProgramData runtime files are missing
if not exist "C:\ProgramData\BiometricUnlock\creds.dat" (
    echo [WARN] Missing C:\ProgramData\BiometricUnlock\creds.dat
    echo        Run windows_credential_provider\setup_credentials.py before testing.
)
if not exist "C:\ProgramData\BiometricUnlock\ipc_config.json" (
    echo [WARN] Missing C:\ProgramData\BiometricUnlock\ipc_config.json
    echo        Generate it from desktop_client\config.py before testing.
)

echo.
echo [OK]   BiometricUnlockProvider.dll deployed and registered!
echo        Press Win + L to test on the Windows sign-in screen.
echo.
pause
