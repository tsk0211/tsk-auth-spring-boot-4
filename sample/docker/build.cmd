@echo off
setlocal

rem Run from wherever it's invoked -- always resolve to this script's own directory
rem (sample\docker), since docker-compose.yml, docker-compose.nginx.yml, and .env all live here.
cd /d "%~dp0"

rem Pass --no-cache to force a full rebuild with no layer reuse -- use this whenever you're not
rem sure a source change actually made it into the image (e.g. after editing a library module).
set NOCACHE=
:parse_args
if "%~1"=="" goto done_args
if /I "%~1"=="--no-cache" set NOCACHE=--no-cache
shift
goto parse_args
:done_args

echo Building tsk-auth-base...
docker compose build %NOCACHE% tsk-auth-base
if errorlevel 1 (
    echo.
    echo Build failed while building tsk-auth-base.
    exit /b 1
)

echo Building remaining services...
docker compose build %NOCACHE% backend gateway agent-service frontend
if errorlevel 1 (
    echo.
    echo Build failed while building backend/gateway/agent-service/frontend.
    exit /b 1
)

echo.
echo Done. Choose a mode to run:
echo.
echo   Gateway mode (Spring Cloud Gateway -- JWT validated at edge):
echo     docker compose --env-file .env up -d
echo.
echo   Nginx mode (plain ingress -- JWT validated per-service):
echo     docker compose -f docker-compose.yml -f docker-compose.nginx.yml --env-file .env up -d

endlocal
