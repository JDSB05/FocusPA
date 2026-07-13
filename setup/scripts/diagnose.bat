@echo off
REM ============================================================================
REM DIAGNÓSTICO - Focuspa System Status
REM ============================================================================
REM Localização: setup/scripts/diagnose.bat
REM Chamado por: setup/run.bat
REM ============================================================================

setlocal enabledelayedexpansion

color 0A
cls

echo.
echo ============================================================================
echo  DIAGNÓSTICO - Focuspa System Status
echo ============================================================================
echo.
echo Timestamp: %date% %time%
echo.

set "ERRORS=0"
set "WARNINGS=0"

REM ===========================================================================
REM [1] Verificar Conda
REM ===========================================================================
echo [1] Verificando Conda...

where conda >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Conda não encontrado no PATH
    set /a ERRORS=!ERRORS!+1
) else (
    echo [OK] Conda encontrado
    conda --version
)
echo.

REM ===========================================================================
REM [2] Verificar Environment focus-gpu
REM ===========================================================================
echo [2] Verificando environment focus-gpu...

conda info --envs 2>nul | findstr /I "focus-gpu" >nul
if errorlevel 1 (
    echo [ERROR] Environment focus-gpu não existe
    echo [INFO] Execute: setup\run.bat e escolha [1]
    set /a ERRORS=!ERRORS!+1
) else (
    echo [OK] Environment focus-gpu encontrado
    conda list -n focus-gpu 2>nul | findstr /I "python" >nul
    if not errorlevel 1 (
        echo [OK] Python instalado em focus-gpu
    )
)
echo.

REM ===========================================================================
REM [3] Verificar PyTorch
REM ===========================================================================
echo [3] Verificando PyTorch...

conda run -n focus-gpu python -c "import torch; print('[OK] PyTorch:', torch.__version__)" 2>nul
if errorlevel 1 (
    echo [ERROR] Falha ao importar PyTorch
    set /a ERRORS=!ERRORS!+1
) else (
    echo [OK] PyTorch funcional
)
echo.

REM ===========================================================================
REM [4] Verificar CUDA
REM ===========================================================================
echo [4] Verificando CUDA...

set "CUDA_FOUND=0"
where nvidia-smi >nul 2>nul
if not errorlevel 1 (
    echo [OK] NVIDIA drivers encontrados
    nvidia-smi --query-gpu=name,compute_cap --format=csv,noheader 2>nul
    set "CUDA_FOUND=1"
) else (
    echo [WARNING] nvidia-smi não encontrado
    set /a WARNINGS=!WARNINGS!+1
)

conda run -n focus-gpu python -c "import torch; cuda_available = torch.cuda.is_available(); print('[' + ('OK' if cuda_available else 'WARNING') + '] CUDA available:', cuda_available)" 2>nul
echo.

REM ===========================================================================
REM [5] Verificar Docker
REM ===========================================================================
echo [5] Verificando Docker...

where docker >nul 2>nul
if errorlevel 1 (
    echo [WARNING] Docker não encontrado
    set /a WARNINGS=!WARNINGS!+1
) else (
    echo [OK] Docker encontrado
    docker --version
    
    echo.
    echo [INFO] Containers Docker:
    docker-compose ps 2>nul
    if errorlevel 1 (
        echo [WARNING] docker-compose.yml não encontrado ou erro
        set /a WARNINGS=!WARNINGS!+1
    )
)
echo.

REM ===========================================================================
REM [6] Verificar PostgreSQL
REM ===========================================================================
echo [6] Verificando PostgreSQL...

timeout /t 1 /nobreak >nul 2>nul
psql -h localhost -U focuspa -d focus_db -c "SELECT version();" 2>nul >nul
if not errorlevel 1 (
    echo [OK] PostgreSQL acessível em localhost:5432
) else (
    echo [INFO] PostgreSQL não acessível (pode estar parado)
)
echo.

REM ===========================================================================
REM [7] Verificar ElasticSearch
REM ===========================================================================
echo [7] Verificando ElasticSearch...

curl -s http://localhost:9200/ 2>nul | findstr /I "version" >nul
if not errorlevel 1 (
    echo [OK] ElasticSearch acessível em localhost:9200
) else (
    echo [INFO] ElasticSearch não acessível (pode estar parado)
)
echo.

REM ===========================================================================
REM [8] Verificar Aplicação Focuspa
REM ===========================================================================
echo [8] Verificando aplicação Focuspa...

if not exist "%cd%\..\..\app" (
    echo [ERROR] Diretório app não encontrado
    set /a ERRORS=!ERRORS!+1
) else (
    echo [OK] Diretório app encontrado
)
echo.

REM ===========================================================================
REM RESUMO FINAL
REM ===========================================================================
echo ============================================================================
echo  RESUMO DO DIAGNÓSTICO
echo ============================================================================
echo.

echo Erros encontrados: %ERRORS%
echo Avisos encontrados: %WARNINGS%
echo.

if %ERRORS% geq 1 (
    color 0C
    echo ❌ STATUS: PROBLEMAS DETECTADOS
    echo.
    echo Passos para resolver:
    echo   1. Execute: setup\run.bat
    echo   2. Escolha [1] Setup Completo
    echo   3. Verifique as mensagens de erro
) else if %WARNINGS% geq 1 (
    color 0E
    echo ⚠️  STATUS: COM AVISOS
    echo.
    echo Dicas:
    echo   - Docker pode estar parado (docker-compose up -d)
) else (
    color 0A
    echo ✓ STATUS: TUDO OK
    echo.
    echo Sistema pronto para usar!
)

echo.
echo ============================================================================
echo.

pause
