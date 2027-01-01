@echo off
setlocal

REM ============================================================================
REM  AWSS - Automated Web Security Assessment Framework
REM  Windows startup script for the AWSS web stack (API + Dashboard).
REM
REM  Design goals (2026-12-21):
REM    - CWD-independent: every path is anchored to %~dp0 (this script's folder).
REM    - From the very first line, all diagnostic output is tee'd into a fixed
REM      log file in the AWSS root (awss-startup.log) so a close-without-output
REM      can always be diagnosed afterwards.
REM    - The window is guaranteed to stay open on EVERY exit path (error, user
REM      abort, or the normal end) by placing a `pause` at the end of each path
REM      and an unconditional `pause` at the very bottom of the file.
REM    - API and Dashboard run in separate `cmd /k` windows; their own startup
REM      errors remain visible in each window.
REM    - No duplicate services: ports 8000 / 3000 are checked before starting.
REM
REM  Keep this file ASCII-only with CRLF line endings so it parses reliably in
REM  cmd.exe when launched by double-clicking it in Explorer.
REM
REM  cmd.exe parsing rule that this script must respect:
REM    Every message passed to :LOG is ONE single quoted argument:
REM        call :LOG "message"
REM    :LOG reads the message via %~1 and MUST NOT expand %~1 inside a
REM    parenthesized `if ... (...) else (...)` block. Literal parentheses inside
REM    a quoted call argument are safe only when :LOG branches with `goto` and
REM    uses `echo(%~1` outside any parenthesized block.
REM ============================================================================

REM --- Resolve the AWSS root from this script's own location ------------------
set "ROOT_DIR=%~dp0"
set "LOG_FILE=%ROOT_DIR%awss-startup.log"
cd /d "%ROOT_DIR%"

REM --- Open a fresh log for this run and record the launch context -----------
> "%LOG_FILE%" echo([INFO] AWSS startup log - run started
>> "%LOG_FILE%" echo([INFO] Timestamp: %date% %time%
>> "%LOG_FILE%" echo([INFO] AWSS root: %ROOT_DIR%
>> "%LOG_FILE%" echo([INFO] Working directory: %CD%

REM --- Configuration ----------------------------------------------------------
set "API_URL=http://127.0.0.1:8000"
set "DASHBOARD_URL=http://127.0.0.1:3000"
set "API_HEALTH_ENDPOINT=%API_URL%/api/health"
set "DASHBOARD_READY_ENDPOINT=%DASHBOARD_URL%"
set "MAX_STARTUP_WAIT=60"
set "HEALTH_POLL_INTERVAL=2"
set "TITLE_API=AWSS Web API"
set "TITLE_DASHBOARD=AWSS Dashboard"

call :LOG "============================================================"
call :LOG "AWSS - Automated Web Security Assessment Framework"
call :LOG "Starting web stack (API + Dashboard)..."
call :LOG "AWSS root: %ROOT_DIR%"
call :LOG "============================================================"
call :LOG

REM ============================================================================
REM 1. Verify the AWSS root directory is intact
REM ============================================================================
if not exist "%ROOT_DIR%pyproject.toml" (
    call :LOG "[ERROR] AWSS root not found."
    call :LOG "This script must sit next to pyproject.toml in: %ROOT_DIR%"
    call :LOG
    call :LOG "Move start-awss.bat into the AWSS project root,"
    call :LOG "then double-click it again."
    call :LOG
    call :LOG "[FULL LOG] %LOG_FILE%"
    pause
    exit /b 1
)

REM ============================================================================
REM 2. Bootstrap toolchains and restore locked dependencies on first launch
REM ============================================================================
where powershell.exe >nul 2>&1
if errorlevel 1 (
    call :LOG "[ERROR] Windows PowerShell is required for first-run setup."
    pause
    exit /b 1
)

call :LOG "[SETUP] Checking prerequisites and installing locked dependencies..."
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT_DIR%install-awss.ps1"
if errorlevel 1 (
    call :LOG "[ERROR] AWSS setup failed. Read the installer error above and retry."
    call :LOG "[FULL LOG] %LOG_FILE%"
    pause
    exit /b 1
)

where uv >nul 2>&1
if errorlevel 1 (
    call :LOG "[ERROR] uv is still unavailable after setup. Open a new terminal and retry."
    pause
    exit /b 1
)

where pnpm.cmd >nul 2>&1
if errorlevel 1 (
    call :LOG "[ERROR] pnpm is still unavailable after setup. Open a new terminal and retry."
    pause
    exit /b 1
)

where curl >nul 2>&1
if errorlevel 1 (
    call :LOG "[ERROR] 'curl' was not found."
    call :LOG "curl ships with Windows 10/11. Update Windows, then retry."
    call :LOG
    call :LOG "[FULL LOG] %LOG_FILE%"
    pause
    exit /b 1
)

REM ============================================================================
REM 3. Detect already-running instances (duplicate prevention)
REM ============================================================================
call :LOG "[CHECK] Looking for existing AWSS processes..."

netstat -ano | findstr /C:":8000 " | findstr "LISTENING" >nul 2>&1
if not errorlevel 1 (
    call :LOG "[WARN] Port 8000 is already in use (the API may already be running)."
    call :LOG "If this is a previous AWSS instance, close that window first."
    call :LOG
    choice /C YN /M "Start the API anyway? (Y/N): "
    if errorlevel 2 (
        call :LOG "[INFO] Aborted by user. No service was started."
        call :LOG
        call :LOG "[FULL LOG] %LOG_FILE%"
        pause
        exit /b 1
    )
)

netstat -ano | findstr /C:":3000 " | findstr "LISTENING" >nul 2>&1
if not errorlevel 1 (
    call :LOG "[WARN] Port 3000 is already in use (the Dashboard may already be running)."
    call :LOG "If this is a previous AWSS instance, close that window first."
    call :LOG
    choice /C YN /M "Start the Dashboard anyway? (Y/N): "
    if errorlevel 2 (
        call :LOG "[INFO] Aborted by user. No service was started."
        call :LOG
        call :LOG "[FULL LOG] %LOG_FILE%"
        pause
        exit /b 1
    )
)

REM ============================================================================
REM 4. Start the API server in its own window
REM    (The window title is set via the first quoted arg to `start`; the child
REM     `cmd /k` inherits the CWD set above, so uv can find the project.)
REM ============================================================================
call :LOG
call :LOG "[START] Starting AWSS Web API on %API_URL% ..."
start "%TITLE_API%" cmd /k "uv run --no-sync webvigil-web serve --host 127.0.0.1 --port 8000"
call :LOG "[INFO] API launched in window: %TITLE_API% (its own errors show there)."

REM ============================================================================
REM 5. Wait for the API health endpoint
REM ============================================================================
call :LOG "[WAIT]  Waiting for the API health check (max %MAX_STARTUP_WAIT%s)..."
set "ELAPSED=0"
set "API_READY=0"

:API_POLL_LOOP
if %ELAPSED% geq %MAX_STARTUP_WAIT% (
    goto API_FAILED
)

curl -s -f --max-time 3 "%API_HEALTH_ENDPOINT%" >nul 2>&1
if not errorlevel 1 (
    call :LOG "[OK]    API is healthy at %API_URL%"
    set "API_READY=1"
    goto API_DONE
)

timeout /t %HEALTH_POLL_INTERVAL% >nul
set /a ELAPSED+=%HEALTH_POLL_INTERVAL%
goto API_POLL_LOOP

:API_FAILED
call :LOG
call :LOG "[FAIL]  The API did not become healthy within %MAX_STARTUP_WAIT% seconds."
call :LOG "Open the window titled %TITLE_API% and read the error shown there."
call :LOG "Common causes:"
call :LOG "    Port 8000 already in use (see the duplicate check above)"
call :LOG "    Dependencies missing: run 'uv sync' in the AWSS root"
call :LOG "    Database not migrated: run 'uv run alembic upgrade head'"
call :LOG
call :LOG "[FULL LOG] %LOG_FILE%"
pause
exit /b 1

:API_DONE

REM ============================================================================
REM 6. Start the Dashboard in its own window
REM ============================================================================
call :LOG
call :LOG "[START] Starting AWSS Dashboard on %DASHBOARD_URL% ..."
cd /d "%ROOT_DIR%web"
start "%TITLE_DASHBOARD%" cmd /k "pnpm.cmd dev"
cd /d "%ROOT_DIR%"
call :LOG "[INFO] Dashboard launched in window: %TITLE_DASHBOARD% (its own errors show there)."

REM ============================================================================
REM 7. Wait for the Dashboard to be ready
REM ============================================================================
call :LOG "[WAIT]  Waiting for the Dashboard to compile (max %MAX_STARTUP_WAIT%s)..."
set "ELAPSED=0"
set "DASHBOARD_READY=0"

:DASHBOARD_POLL_LOOP
if %ELAPSED% geq %MAX_STARTUP_WAIT% (
    goto DASHBOARD_DONE
)

curl -s -f --max-time 5 "%DASHBOARD_READY_ENDPOINT%" >nul 2>&1
if not errorlevel 1 (
    call :LOG "[OK]    Dashboard is ready at %DASHBOARD_URL%"
    set "DASHBOARD_READY=1"
    goto DASHBOARD_DONE
)

timeout /t %HEALTH_POLL_INTERVAL% >nul
set /a ELAPSED+=%HEALTH_POLL_INTERVAL%
goto DASHBOARD_POLL_LOOP

:DASHBOARD_DONE

REM ============================================================================
REM 8. Startup summary
REM ============================================================================
call :LOG
call :LOG "============================================================"
call :LOG "AWSS Stack Startup Complete"
call :LOG "============================================================"
call :LOG
call :LOG "Dashboard:      %DASHBOARD_URL%"
call :LOG "API (Swagger):  %API_URL%/docs"
call :LOG "API health:     %API_HEALTH_ENDPOINT%"
call :LOG
if "%API_READY%"=="1" (
    call :LOG "[OK]   API is responding to health checks"
) else (
    call :LOG "[WARN] API health check was inconclusive - check the API window"
)
if "%DASHBOARD_READY%"=="1" (
    call :LOG "[OK]   Dashboard is accessible"
) else (
    call :LOG "[WARN] Dashboard readiness not confirmed; it may still be compiling."
    call :LOG "You can open %DASHBOARD_URL% in your browser manually."
)
call :LOG
call :LOG "First run: open the dashboard, create your account, then start scanning."
call :LOG
call :LOG "The API and Dashboard run in separate windows."
call :LOG "Close those windows to stop the services."
call :LOG "This window is safe to close - it will not stop the services."
call :LOG
call :LOG "[FULL LOG] %LOG_FILE%"
call :LOG "============================================================"
call :LOG
call :LOG "Press any key to close this window..."

REM ============================================================================
REM Unconditional end-of-file pause. If execution reached here, keep the window
REM open so the user can read the summary and the log path. This also acts as
REM the final safety net so the window does not flash and disappear.
REM ============================================================================
pause
exit /b 0

REM ============================================================================
REM :LOG - print one line to BOTH the console and the fixed log file.
REM        Call convention:  call :LOG "message"   (one quoted argument)
REM        Branches with `goto` instead of an `if (...) else (...)` block so
REM        %~1 is NEVER expanded inside parentheses. Literal `(` and `)` inside
REM        messages are safe. `echo(` also preserves leading `/`, `?`, or `.`.
REM        `call :LOG` with no argument prints/tees a blank line.
REM ============================================================================
:LOG
if "%~1"=="" goto :LOG_BLANK
echo(%~1
>> "%LOG_FILE%" echo(%~1
exit /b 0

:LOG_BLANK
echo.
>> "%LOG_FILE%" echo.
exit /b 0
