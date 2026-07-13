@echo off
REM ============================================================================
REM QUICK START - Focuspa Environment
REM ============================================================================
REM Localização: setup/scripts/quick-start.bat
REM Chamado por: setup/run.bat
REM ============================================================================

setlocal enabledelayedexpansion

color 0B
cls

echo.
echo ============================================================================
echo  QUICK START - Focuspa Environment
echo ============================================================================
echo.

REM Definir variáveis de ambiente necessárias
set "KMP_DUPLICATE_LIB_OK=TRUE"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONUNBUFFERED=1"
set "PYTHONPATH=%cd%\..\.."

echo [INFO] Configurando variáveis de ambiente...
echo   - KMP_DUPLICATE_LIB_OK=TRUE
echo   - PYTHONPATH=%PYTHONPATH%
echo   - Environment: focus-gpu
echo.

REM Procurar conda
where conda >nul 2>nul
if errorlevel 1 (
    REM Procurar em locais comuns
    if exist "C:\ProgramData\miniconda3\Scripts\conda.exe" (
        call "C:\ProgramData\miniconda3\Scripts\activate.bat" focus-gpu
    ) else if exist "C:\Users\%USERNAME%\miniconda3\Scripts\conda.exe" (
        call "C:\Users\%USERNAME%\miniconda3\Scripts\activate.bat" focus-gpu
    ) else (
        echo [ERRO] Conda não encontrado!
        echo Execute primeiro: setup\run.bat e escolha [1]
        pause
        exit /b 1
    )
) else (
    REM Conda está no PATH
    call conda activate focus-gpu
)

echo.
echo [OK] Environment focus-gpu ativado!
echo.
echo COMANDOS DISPONÍVEIS:
echo.
echo   Iniciar Flask Web:
echo     ^> python -m flask run
echo     ^> Acesso: http://localhost:5000
echo.
echo   Iniciar Daemon de Anomalias:
echo     ^> python app/services/anomaly_service.py
echo.
echo   Testar PyTorch/GPU:
echo     ^> python -c "import torch; print('CUDA:', torch.cuda.is_available())"
echo.
echo   Ver Docker services:
echo     ^> docker-compose ps
echo.
echo   Ver logs Docker:
echo     ^> docker-compose logs -f
echo.
echo   Parar Docker services:
echo     ^> docker-compose down
echo.
echo   Reinstalar dependências:
echo     ^> pip install -r requirements.txt
echo.
echo ============================================================================
echo.
echo Pressione ENTER para abrir prompt, ou feche este janela.
echo.

cmd /k
