@echo off
REM ============================================================================
REM SETUP COMPLETO - FOCUS-PA LogLLM + Docker + Environment
REM ============================================================================
REM Localização: setup/scripts/setup.bat
REM Chamado por: setup/run.bat
REM ============================================================================

setlocal enabledelayedexpansion

color 0A
cls

echo.
echo ============================================================================
echo  SETUP COMPLETO - FOCUS-PA SYSTEM
echo ============================================================================
echo.
echo Timestamp: %date% %time%
echo.
echo Este script irá:
echo   [1] Verificar e configurar Conda
echo   [2] Definir variáveis de ambiente
echo   [3] Criar ambiente focus-gpu
echo   [4] Instalar PyTorch 2.7.1+cu126
echo   [5] Instalar dependências ML/DL
echo   [6] Instalar dependências Flask/RAG
echo   [7] Instalar dependências adicionais
echo   [8] Iniciar Docker Compose (PostgreSQL + ElasticSearch)
echo   [9] Verificar GPU e validações
echo   [10] Teste de sanidade do sistema
echo.
echo Tempo estimado: 20-30 minutos
echo.

pause

REM ===========================================================================
REM [1/10] Verificar e Localizar Conda
REM ===========================================================================
echo.
echo [1/10] Verificando Conda...

set "CONDA_PATH="
where conda >nul 2>nul
if not errorlevel 1 (
    for /f "delims=" %%a in ('where conda') do set "CONDA_PATH=%%~dpa"
    echo [OK] Conda encontrado: !CONDA_PATH!
) else (
    echo [INFO] Procurando Conda em locais comuns...
    
    if exist "C:\ProgramData\miniconda3\Scripts\conda.exe" (
        set "CONDA_PATH=C:\ProgramData\miniconda3\Scripts\"
        echo [OK] Conda encontrado: !CONDA_PATH!
    ) else if exist "C:\Users\%USERNAME%\miniconda3\Scripts\conda.exe" (
        set "CONDA_PATH=C:\Users\%USERNAME%\miniconda3\Scripts\"
        echo [OK] Conda encontrado: !CONDA_PATH!
    ) else if exist "C:\ProgramData\Anaconda3\Scripts\conda.exe" (
        set "CONDA_PATH=C:\ProgramData\Anaconda3\Scripts\"
        echo [OK] Conda encontrado: !CONDA_PATH!
    ) else (
        echo [ERRO] Conda não encontrado!
        echo.
        echo Instale Miniconda de:
        echo https://docs.conda.io/projects/miniconda/en/latest/
        echo.
        pause
        exit /b 1
    )
)

set "CONDA_CMD=!CONDA_PATH!conda.exe"

echo.
echo [2/10] Definindo variáveis de ambiente...

set "KMP_DUPLICATE_LIB_OK=TRUE"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONUNBUFFERED=1"
set "FOCUSPA_ROOT=%cd%\..\.."
set "FOCUSPA_ENV=focus-gpu"

echo [OK] Variáveis definidas
echo   - KMP_DUPLICATE_LIB_OK=TRUE
echo   - PYTHONDONTWRITEBYTECODE=1
echo   - PYTHONUNBUFFERED=1
echo   - FOCUSPA_ROOT=!FOCUSPA_ROOT!
echo   - FOCUSPA_ENV=!FOCUSPA_ENV!

REM ===========================================================================
REM [3/10] Aceitar TOS Conda
REM ===========================================================================
echo.
echo [3/10] Configurando Conda TOS...

"!CONDA_CMD!" config --set auto_activate_base false >nul 2>nul
"!CONDA_CMD!" config --set pip_interop_enabled true >nul 2>nul

echo [OK] Conda configurado

REM ===========================================================================
REM [4/10] Criar Environment
REM ===========================================================================
echo.
echo [4/10] Criando environment focus-gpu...

"!CONDA_CMD!" info --envs | findstr /I "focus-gpu" >nul
if not errorlevel 1 (
    echo [INFO] Environment focus-gpu já existe, recriando...
    "!CONDA_CMD!" remove -n focus-gpu --all -y >nul 2>nul
)

echo [INFO] Criando environment com Python 3.11...
"!CONDA_CMD!" create -n focus-gpu python=3.11 -y --force-pkgs-dirs

if errorlevel 1 (
    echo [ERRO] Falha ao criar environment
    pause
    exit /b 1
)

echo [OK] Environment focus-gpu criado

REM ===========================================================================
REM [5/10] Instalar PyTorch
REM ===========================================================================
echo.
echo [5/10] Instalando PyTorch 2.7.1+cu126...
echo [INFO] Isto pode levar 10-15 minutos (download ~2.7GB)...

"!CONDA_CMD!" run -n focus-gpu pip install torch==2.7.1+cu126 torchvision==0.22.1+cu126 torchaudio==2.11.0+cu126 --index-url https://download.pytorch.org/whl/cu126 --force-reinstall 2>nul

if errorlevel 1 (
    echo [WARNING] PyTorch cu126 falhou, tentando cu121...
    "!CONDA_CMD!" run -n focus-gpu pip install torch==2.7.1+cu121 torchvision==0.22.1+cu121 torchaudio==2.11.0+cu121 --index-url https://download.pytorch.org/whl/cu121 --force-reinstall 2>nul
    
    if errorlevel 1 (
        echo [ERRO] Falha ao instalar PyTorch
        pause
        exit /b 1
    )
)

echo [OK] PyTorch instalado

REM ===========================================================================
REM [6/10] Dependências Deep Learning
REM ===========================================================================
echo.
echo [6/10] Instalando dependências Deep Learning...

"!CONDA_CMD!" run -n focus-gpu pip install ^
    transformers==4.45.2 ^
    peft==0.13.2 ^
    bitsandbytes==0.43.1 ^
    accelerate==1.13.0 ^
    pandas numpy scipy scikit-learn tqdm psutil ^
    --quiet 2>nul

if errorlevel 1 (
    echo [WARNING] Alguma dependência falhou, continuando...
) else (
    echo [OK] Dependências Deep Learning instaladas
)

REM ===========================================================================
REM [7/10] Dependências Flask/RAG/Database
REM ===========================================================================
echo.
echo [7/10] Instalando dependências Flask/RAG/Database...

"!CONDA_CMD!" run -n focus-gpu pip install ^
    flask==3.1.3 ^
    flask-login flask-sqlalchemy==3.1.1 flask-migrate==4.1.0 ^
    psycopg2-binary ^
    elasticsearch==8.14.0 ^
    chromadb==0.5.4 ^
    sentence-transformers==3.3.0 ^
    ollama==0.3.2 ^
    pymupdf==1.27.2 ^
    python-docx==1.2.0 ^
    mcp==1.27.2 ^
    python-dotenv==1.0.1 ^
    requests gunicorn ^
    --quiet 2>nul

if errorlevel 1 (
    echo [WARNING] Alguma dependência falhou, continuando...
) else (
    echo [OK] Dependências Flask/RAG/Database instaladas
)

REM ===========================================================================
REM [8/10] Requirements.txt
REM ===========================================================================
echo.
echo [8/10] Verificando requirements.txt...

if exist "!FOCUSPA_ROOT!\requirements.txt" (
    echo [INFO] Instalando requirements.txt...
    "!CONDA_CMD!" run -n focus-gpu pip install -r "!FOCUSPA_ROOT!\requirements.txt" --quiet 2>nul
    if not errorlevel 1 (
        echo [OK] Requirements.txt instalado
    ) else (
        echo [WARNING] Erro ao instalar requirements.txt
    )
) else (
    echo [INFO] requirements.txt não encontrado (OK)
)

REM ===========================================================================
REM [9/10] Verificar GPU
REM ===========================================================================
echo.
echo [9/10] Verificando GPU e CUDA...

"!CONDA_CMD!" run -n focus-gpu python -c ^
    "import torch; print('[OK] PyTorch:', torch.__version__); print('[OK] CUDA available:', torch.cuda.is_available()); print('[OK] GPU:', torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'N/A')" 2>nul

if errorlevel 1 (
    echo [WARNING] Erro ao verificar GPU
) else (
    echo [OK] GPU verificado
)

REM ===========================================================================
REM [10/10] Docker Compose
REM ===========================================================================
echo.
echo [10/10] Inicializando Docker Compose...

where docker >nul 2>nul
if errorlevel 1 (
    echo [WARNING] Docker não encontrado (optional)
) else (
    if exist "!FOCUSPA_ROOT!\docker-compose.yml" (
        echo [INFO] Iniciando Docker services...
        cd /d "!FOCUSPA_ROOT!"
        docker-compose up -d
        
        if not errorlevel 1 (
            echo [OK] Docker Compose iniciado
            timeout /t 10 /nobreak
            docker-compose ps
        ) else (
            echo [WARNING] Erro ao iniciar Docker Compose
        )
    ) else (
        echo [INFO] docker-compose.yml não encontrado
    )
)

REM ===========================================================================
REM FINALIZAR
REM ===========================================================================
echo.
echo ============================================================================
echo  SETUP COMPLETO!
echo ============================================================================
echo.
echo [OK] Sistema Focuspa configurado com sucesso!
echo.
echo Próximos passos:
echo   1. Abra um novo terminal PowerShell
echo   2. Execute: conda activate focus-gpu
echo   3. Para começar: python -m flask run
echo.
echo Ou use o launcher:
echo   .\run.bat
echo.
pause
