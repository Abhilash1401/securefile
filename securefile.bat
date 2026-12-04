@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "JAR_PATH=%SCRIPT_DIR%build\libs\securefile-1.0.0.jar"

if not exist "%JAR_PATH%" (
    echo Building and testing SecureFile...
    call "%SCRIPT_DIR%gradlew.bat" -p "%SCRIPT_DIR%" build --no-daemon
    if errorlevel 1 exit /b %errorlevel%
)

if "%~1"=="" (
    start "" javaw -jar "%JAR_PATH%"
) else (
    java -jar "%JAR_PATH%" %*
)
exit /b %errorlevel%
