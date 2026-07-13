@echo off
REM ============================================================================
REM START ALL - Arranque automatico completo do Focuspa
REM Ordem: Docker -> healthchecks -> Ollama -> MCP Server -> Flask -> Daemon
REM Uso:  start-all.bat            (pergunta se inicia o daemon)
REM       start-all.bat /daemon    (inicia tudo incluindo o daemon, sem perguntar)
REM       start-all.bat /nodaemon  (inicia tudo menos o daemon, sem perguntar)
REM ============================================================================
setlocal enabledelayedexpansion

REM Raiz do projeto (este script esta em setup\scripts)
pushd "%~dp0..\.."
set "ROOT=%CD%"
set "CONDA_ENV=focus-gpu"
set "KMP_DUPLICATE_LIB_OK=TRUE"
set "PYTHONPATH=%ROOT%"

echo.
echo ============================================================================
echo  START ALL - Focuspa   (raiz: %ROOT%)
echo ============================================================================

REM ---------------------------------------------------------------------------
echo.
echo [1/6] Docker services (PostgreSQL, Elasticsearch, Chroma)...
where docker >nul 2>nul
if errorlevel 1 (
    echo [AVISO] Docker nao encontrado no PATH - a saltar.
) else (
    docker compose up -d 2>nul
    if errorlevel 1 docker-compose up -d
)

REM ---------------------------------------------------------------------------
echo.
echo [2/6] Healthchecks...
echo   - Elasticsearch (localhost:9200)
call :wait_http "http://localhost:9200" 60
if errorlevel 1 (echo     [AVISO] sem resposta em 60s) else (echo     [OK])
echo   - ChromaDB (localhost:8000)
call :wait_http "http://localhost:8000/api/v1/heartbeat" 30
if errorlevel 1 (echo     [AVISO] sem resposta em 30s) else (echo     [OK])

REM ---------------------------------------------------------------------------
echo.
echo [3/6] Ollama (localhost:11434)...
curl -s -m 2 -o nul http://localhost:11434 2>nul
if errorlevel 1 (
    echo   [INFO] A iniciar Ollama em background...
    start "Ollama" /min cmd /c "ollama serve"
    call :wait_http "http://localhost:11434" 30
    if errorlevel 1 (echo   [AVISO] Ollama nao respondeu - verifica a instalacao) else (echo   [OK] Ollama ativo)
) else (
    echo   [OK] Ollama ja estava ativo
)

REM ---------------------------------------------------------------------------
echo.
echo [4/6] MCP Server (localhost:9400)...
call :is_listening 9400
if errorlevel 1 (
    start "MCP Server (Focuspa)" cmd /k "cd /d %ROOT% && call conda activate %CONDA_ENV% && python mcp_server.py"
    call :wait_port 9400 40
    if errorlevel 1 (echo   [AVISO] MCP Server nao abriu a porta 9400 em 40s) else (echo   [OK] MCP Server ativo)
) else (
    echo   [OK] MCP Server ja estava ativo
)

REM ---------------------------------------------------------------------------
echo.
echo [5/6] Flask Web (localhost:5000)...
call :is_listening 5000
if errorlevel 1 (
    start "Flask (Focuspa)" cmd /k "cd /d %ROOT% && call conda activate %CONDA_ENV% && set KMP_DUPLICATE_LIB_OK=TRUE && set PYTHONPATH=%ROOT% && python -m flask run"
    echo   [OK] Flask a arrancar em janela propria
) else (
    echo   [OK] Flask ja estava ativo
)

REM ---------------------------------------------------------------------------
echo.
echo [6/6] Daemon de anomalias (LogLLM na GPU)...
set "START_DAEMON="
if /i "%~1"=="/daemon"   set "START_DAEMON=s"
if /i "%~1"=="/nodaemon" set "START_DAEMON=n"
if not defined START_DAEMON set /p START_DAEMON="  Iniciar o daemon agora? (s/n): "
if /i "!START_DAEMON!"=="s" (
    start "Anomaly Daemon (Focuspa)" cmd /k "cd /d %ROOT% && call conda activate %CONDA_ENV% && set KMP_DUPLICATE_LIB_OK=TRUE && set PYTHONPATH=%ROOT% && python app\services\anomaly_service.py"
    echo   [OK] Daemon a arrancar em janela propria (Ctrl+C nessa janela mostra o resumo do Auditor)
) else (
    echo   [INFO] Daemon nao iniciado. Para iniciar depois: launcher opcao [6]
)

echo.
echo ============================================================================
echo  TUDO PRONTO
echo    Web:        http://localhost:5000
echo    MCP Server: http://localhost:9400/mcp
echo    Ollama:     http://localhost:11434
echo    Elastic:    http://localhost:9200
echo ============================================================================
echo.
popd
pause
exit /b 0

REM ===========================================================================
REM Funcoes auxiliares
REM ===========================================================================

:wait_http
REM %1 = url, %2 = segundos maximos
setlocal
set /a _TRIES=%~2
:wh_loop
curl -s -m 2 -o nul %~1 2>nul
if not errorlevel 1 (endlocal & exit /b 0)
timeout /t 1 /nobreak >nul
set /a _TRIES-=1
if !_TRIES! gtr 0 goto :wh_loop
endlocal & exit /b 1

:wait_port
REM %1 = porta, %2 = segundos maximos
setlocal
set /a _TRIES=%~2
:wp_loop
call :is_listening %~1
if not errorlevel 1 (endlocal & exit /b 0)
timeout /t 1 /nobreak >nul
set /a _TRIES-=1
if !_TRIES! gtr 0 goto :wp_loop
endlocal & exit /b 1

:is_listening
REM %1 = porta. errorlevel 0 se houver LISTENING nessa porta
netstat -ano 2>nul | findstr "LISTENING" | findstr ":%~1 " >nul 2>nul
exit /b %errorlevel%
