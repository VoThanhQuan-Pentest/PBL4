@echo off
setlocal DisableDelayedExpansion
set "NODE_OPTIONS="
set "NODE_PATH="
set "NODE_EXTRA_CA_CERTS="
set "NODE_TLS_REJECT_UNAUTHORIZED="
set "NODE_V8_COVERAGE="
set "NODE_DEBUG="
set "NODE_DEBUG_NATIVE="
set "DEBUG="
set "DEBUG_FILE="
set "PWDEBUG="
set "SSLKEYLOGFILE="
set "PLAYWRIGHT_TEST_BASE_URL="
set "PLAYWRIGHT_HOST_PLATFORM_OVERRIDE="
set "PLAYWRIGHT_BROWSERS_PATH=%~dp0browsers"
"%~dp0runtime\node.exe" "%~dp0app\traffic-cli.mjs" %*
set "FLARE_EXIT=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %FLARE_EXIT%
