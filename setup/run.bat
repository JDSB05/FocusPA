@echo off
REM ============================================================================
REM FOCUSPA MAIN LAUNCHER - Central Hub
REM ============================================================================
REM Script principal que controla tudo
REM Fica em: setup/run.bat
REM Chama scripts em: setup/scripts/
REM Documentação em: setup/docs/
REM ============================================================================

setlocal enabledelayedexpansion

:main_menu
color 0A
cls

echo.
echo ============================================================================
echo  FOCUSPA LAUNCHER - Master Control Hub
echo ============================================================================
echo.
echo Bem-vindo ao Focuspa! Escolha o que deseja fazer:
echo.
echo TUDO-EM-UM:
echo   [A] ⚡ START ALL (arranque automatico completo)
echo       - Docker + healthchecks + Ollama + MCP + Flask
echo       - Daemon opcional no fim
echo.
echo INSTALAÇÃO:
echo   [1] ⚙️  SETUP COMPLETO (primeira vez)
echo       - Instala tudo do zero
echo       - Cria environment conda
echo       - Instala PyTorch, dependências
echo       - Inicia Docker
echo       - Tempo: ~20-30 minutos
echo.
echo INÍCIO RÁPIDO:
echo   [2] 🚀 QUICK START (ambiente já configurado)
echo       - Ativa environment focus-gpu
echo       - Abre shell interactiva
echo       - Pronto para usar!
echo.
echo DIAGNÓSTICO:
echo   [3] 🔍 DIAGNÓSTICO DO SISTEMA
echo       - Verifica Conda, PyTorch, GPU
echo       - Verifica Docker, PostgreSQL, ElasticSearch
echo       - Exibe status completo
echo       - Identifica problemas
echo.
echo DOCKER:
echo   [4] 🐳 DOCKER MANAGER
echo       - Iniciar/parar services
echo       - Ver logs
echo       - Limpar containers
echo       - Gerenciar volumes
echo.
echo APLICAÇÃO:
echo   [5] 🌐 FLASK WEB (http://localhost:5000)
echo       - Inicia aplicação Web
echo       - Interface gráfica
echo       - Ativa ambiente automaticamente
echo.
echo   [6] 🔔 DAEMON DE ANOMALIAS
echo       - Inicia detector de anomalias
echo       - Monitora HDFS logs
echo       - Processa em tempo real
echo       - Ativa ambiente automaticamente
echo.
echo   [M] 🔌 MCP SERVER (porta 9400)
echo       - Ferramentas de pesquisa ES/Chroma para os LLMs
echo       - Necessario para o chat e para o daemon
echo.
echo DOCUMENTAÇÃO:
echo   [7] 📖 VER DOCUMENTAÇÃO
echo       - Abre README.md
echo       - Instruções completas
echo.
echo UTILITÁRIOS:
echo   [8] 🔧 VERIFICAR GPU (nvidia-smi)
echo       - Info detalhada sobre GPU
echo       - Status CUDA
echo.
echo   [9] 💻 SHELL FOCUSPA
echo       - Terminal com environment ativo
echo       - Ambiente completo configurado
echo       - Use: python, pip, etc
echo.
echo OUTROS:
echo   [0] ❌ SAIR
echo.
echo ============================================================================
echo.

set /p CHOICE="Digite a opção desejada (0-9, A, M): "

if /i "%CHOICE%"=="A" goto :start_all
if /i "%CHOICE%"=="M" goto :mcp_server
if "%CHOICE%"=="1" goto :setup
if "%CHOICE%"=="2" goto :quick_start
if "%CHOICE%"=="3" goto :diagnose
if "%CHOICE%"=="4" goto :docker
if "%CHOICE%"=="5" goto :flask
if "%CHOICE%"=="6" goto :daemon
if "%CHOICE%"=="7" goto :docs
if "%CHOICE%"=="8" goto :gpu
if "%CHOICE%"=="9" goto :shell
if "%CHOICE%"=="0" exit /b 0

echo [ERRO] Opção inválida!
timeout /t 2 /nobreak >nul
goto :main_menu

REM ===========================================================================
REM [1] SETUP COMPLETO
REM ===========================================================================
:setup
cls
echo.
echo ============================================================================
echo  SETUP COMPLETO - Focuspa Installation
echo ============================================================================
echo.
echo Este processo irá:
echo   1. Verificar e configurar Conda
echo   2. Criar environment focus-gpu
echo   3. Instalar PyTorch 2.7.1+cu126 (~10 min, 2.7GB)
echo   4. Instalar todas as dependências (~10 min)
echo   5. Iniciar Docker Compose (~2 min)
echo   6. Validar sistema
echo.
echo Tempo total: 20-30 minutos
echo Espaço necessário: ~15GB
echo.

set /p CONFIRM="Deseja continuar? (s/n): "
if /i not "%CONFIRM%"=="s" goto :main_menu

cls
call "%~dp0scripts\setup.bat"
goto :main_menu

REM ===========================================================================
REM [2] QUICK START
REM ===========================================================================
:quick_start
cls
echo.
echo ============================================================================
echo  QUICK START - Focuspa Environment
echo ============================================================================
echo.

call "%~dp0scripts\quick-start.bat"
goto :main_menu

REM ===========================================================================
REM [3] DIAGNÓSTICO
REM ===========================================================================
:diagnose
cls
echo.
call "%~dp0scripts\diagnose.bat"
goto :main_menu

REM ===========================================================================
REM [4] DOCKER MANAGER
REM ===========================================================================
:docker
cls
echo.
call "%~dp0scripts\docker-manager.bat"
goto :main_menu

REM ===========================================================================
REM [5] FLASK WEB
REM ===========================================================================
:flask
cls
echo.
echo ============================================================================
echo  INICIANDO FLASK WEB
echo ============================================================================
echo.

set "KMP_DUPLICATE_LIB_OK=TRUE"
pushd "%~dp0.."
set "PYTHONPATH=%CD%"

REM Tentar ativar environment
where conda >nul 2>nul
if not errorlevel 1 (
    call conda activate focus-gpu
)

echo [INFO] Iniciando Flask...
echo [INFO] Acesse: http://localhost:5000
echo [INFO] Pressione Ctrl+C para parar
echo.

python -m flask run

if errorlevel 1 (
    echo.
    echo [ERRO] Falha ao iniciar Flask
    echo Certifique-se que executou setup.bat primeiro
)

pause
goto :main_menu

REM ===========================================================================
REM [6] DAEMON DE ANOMALIAS
REM ===========================================================================
:daemon
cls
echo.
echo ============================================================================
echo  INICIANDO DAEMON DE ANOMALIAS
echo ============================================================================
echo.

set "KMP_DUPLICATE_LIB_OK=TRUE"
pushd "%~dp0.."
set "PYTHONPATH=%CD%"

REM Tentar ativar environment
where conda >nul 2>nul
if not errorlevel 1 (
    call conda activate focus-gpu
)

echo [INFO] A verificar MCP Server (porta 9400)...
netstat -ano 2>nul | findstr "LISTENING" | findstr ":9400 " >nul 2>nul
if errorlevel 1 (
    echo [INFO] MCP Server nao esta ativo. A iniciar em janela propria...
    start "MCP Server (Focuspa)" cmd /k "cd /d %CD% && call conda activate focus-gpu && python mcp_server.py"
    timeout /t 5 /nobreak >nul
) else (
    echo [OK] MCP Server ja ativo
)
echo [INFO] Iniciando daemon...
echo [INFO] Pressione Ctrl+C para parar
echo.

python app/services/anomaly_service.py

if errorlevel 1 (
    echo.
    echo [ERRO] Falha ao iniciar daemon
    echo Certifique-se que executou setup.bat primeiro
)

pause
goto :main_menu

REM ===========================================================================
REM [7] DOCUMENTAÇÃO
REM ===========================================================================
:docs
echo.
echo [INFO] Abrindo documentação...
echo.

if exist "%~dp0docs\README.md" (
    start notepad "%~dp0docs\README.md"
) else (
    echo [ERRO] README.md não encontrado
)

timeout /t 2 /nobreak >nul
goto :main_menu

REM ===========================================================================
REM [8] GPU INFO
REM ===========================================================================
:gpu
cls
echo.
echo ============================================================================
echo  GPU INFORMATION - nvidia-smi
echo ============================================================================
echo.

where nvidia-smi >nul 2>nul
if errorlevel 1 (
    echo [ERRO] nvidia-smi não encontrado!
    echo Drivers NVIDIA não instalados
) else (
    nvidia-smi
)

echo.
pause
goto :main_menu

REM ===========================================================================
REM [9] SHELL FOCUSPA
REM ===========================================================================
:shell
cls
echo.
echo ============================================================================
echo  SHELL FOCUSPA - Environment Ativo
echo ============================================================================
echo.

set "KMP_DUPLICATE_LIB_OK=TRUE"
pushd "%~dp0.."
set "PYTHONPATH=%CD%"

REM Tentar ativar environment
where conda >nul 2>nul
if not errorlevel 1 (
    call conda activate focus-gpu
)

echo [INFO] Environment focus-gpu ativado
echo [INFO] Digite 'exit' para sair
echo [INFO] Comandos úteis:
echo   - python --version
echo   - python -m flask run
echo   - python app/services/anomaly_service.py
echo.

cmd /k

goto :main_menu

REM ===========================================================================
REM [A] START ALL
REM ===========================================================================
:start_all
cls
call "%~dp0scripts\start-all.bat"
goto :main_menu

REM ===========================================================================
REM [M] MCP SERVER
REM ===========================================================================
:mcp_server
cls
echo.
echo ============================================================================
echo  MCP SERVER (porta 9400)
echo ============================================================================
echo.
netstat -ano 2>nul | findstr "LISTENING" | findstr ":9400 " >nul 2>nul
if not errorlevel 1 (
    echo [OK] MCP Server ja esta ativo na porta 9400
) else (
    pushd "%~dp0.."
    start "MCP Server (Focuspa)" cmd /k "cd /d %CD% && call conda activate focus-gpu && python mcp_server.py"
    echo [OK] MCP Server a arrancar em janela propria
    popd
)
timeout /t 3 /nobreak >nul
goto :main_menu
