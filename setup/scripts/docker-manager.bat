@echo off
REM ============================================================================
REM DOCKER MANAGER - Focuspa Services
REM ============================================================================
REM Localização: setup/scripts/docker-manager.bat
REM Chamado por: setup/run.bat
REM ============================================================================

setlocal enabledelayedexpansion

color 0B
cls

echo.
echo ============================================================================
echo  DOCKER MANAGER - Focuspa Services
echo ============================================================================
echo.

REM Verificar se Docker está instalado
where docker >nul 2>nul
if errorlevel 1 (
    echo [ERRO] Docker não encontrado!
    echo.
    echo Instale Docker Desktop de: https://www.docker.com/products/docker-desktop
    echo.
    pause
    exit /b 1
)

REM Procurar docker-compose.yml
set "COMPOSE_FILE=%cd%\..\..\docker-compose.yml"
if not exist "%COMPOSE_FILE%" (
    echo [ERRO] docker-compose.yml não encontrado!
    echo Procurando em: %COMPOSE_FILE%
    echo.
    pause
    exit /b 1
)

REM Menu de opções
:menu
echo.
echo OPÇÕES:
echo   [1] Iniciar services (docker-compose up -d)
echo   [2] Parar services (docker-compose down)
echo   [3] Ver status services (docker-compose ps)
echo   [4] Ver logs (docker-compose logs -f)
echo   [5] Remover volumes (docker-compose down -v)
echo   [6] Limpar Docker completamente (prune)
echo   [7] Reiniciar services
echo   [8] Sair
echo.

set /p OPTION="Escolha uma opção (1-8): "

if "%OPTION%"=="1" goto :start
if "%OPTION%"=="2" goto :stop
if "%OPTION%"=="3" goto :status
if "%OPTION%"=="4" goto :logs
if "%OPTION%"=="5" goto :remove_volumes
if "%OPTION%"=="6" goto :prune
if "%OPTION%"=="7" goto :restart
if "%OPTION%"=="8" goto :exit

echo [ERRO] Opção inválida!
goto :menu

REM ===========================================================================
REM [1] INICIAR SERVICES
REM ===========================================================================
:start
echo.
echo [INFO] Iniciando Docker services...
cd /d "%cd%\..\.."
docker-compose up -d

if errorlevel 1 (
    echo [ERRO] Falha ao iniciar services
) else (
    echo [OK] Services iniciados
    timeout /t 10 /nobreak
    docker-compose ps
)

goto :menu

REM ===========================================================================
REM [2] PARAR SERVICES
REM ===========================================================================
:stop
echo.
echo [INFO] Parando Docker services...
cd /d "%cd%\..\.."
docker-compose down

if errorlevel 1 (
    echo [ERRO] Falha ao parar services
) else (
    echo [OK] Services parados
)

goto :menu

REM ===========================================================================
REM [3] VER STATUS
REM ===========================================================================
:status
echo.
echo [INFO] Status dos services:
echo.
cd /d "%cd%\..\.."
docker-compose ps

goto :menu

REM ===========================================================================
REM [4] VER LOGS
REM ===========================================================================
:logs
echo.
echo [INFO] Logs dos services (Ctrl+C para sair)...
echo.
cd /d "%cd%\..\.."
docker-compose logs -f

goto :menu

REM ===========================================================================
REM [5] REMOVER VOLUMES
REM ===========================================================================
:remove_volumes
echo.
echo [AVISO] Isto irá DELETAR todos os dados nos volumes!
echo.

set /p CONFIRM="Tem a certeza? Digite 'sim' para confirmar: "

if not "%CONFIRM%"=="sim" (
    echo [CANCELADO]
    goto :menu
)

echo.
echo [INFO] Removendo volumes...
cd /d "%cd%\..\.."
docker-compose down -v

if errorlevel 1 (
    echo [ERRO] Falha ao remover volumes
) else (
    echo [OK] Volumes removidos
)

goto :menu

REM ===========================================================================
REM [6] PRUNE - LIMPEZA COMPLETA
REM ===========================================================================
:prune
echo.
echo [AVISO] Isto irá DELETAR containers, images, volumes não usados!
echo.

set /p CONFIRM="Tem a certeza? Digite 'sim' para confirmar: "

if not "%CONFIRM%"=="sim" (
    echo [CANCELADO]
    goto :menu
)

echo.
echo [INFO] Executando docker system prune...
docker system prune -a --volumes

if errorlevel 1 (
    echo [ERRO] Falha ao executar prune
) else (
    echo [OK] Sistema Docker limpo
)

goto :menu

REM ===========================================================================
REM [7] REINICIAR SERVICES
REM ===========================================================================
:restart
echo.
echo [INFO] Reiniciando Docker services...
cd /d "%cd%\..\.."
docker-compose restart

if errorlevel 1 (
    echo [ERRO] Falha ao reiniciar services
) else (
    echo [OK] Services reiniciados
    timeout /t 5 /nobreak
    docker-compose ps
)

goto :menu

REM ===========================================================================
REM SAIR
REM ===========================================================================
:exit
echo.
echo [INFO] Docker Manager encerrado
echo.

exit /b 0
