#!/bin/bash
################################################################################
# SETUP AUTOMÁTICO - FOCUS-PA LogLLM com GPU
################################################################################
# Este script configura tudo o que é necessário para treinar o modelo LogLLM
# com aceleração GPU NVIDIA.
#
# Requisitos:
# - Conda instalado (miniconda ou anaconda)
# - NVIDIA GPU com driver CUDA 13.2+
# - GPU: NVIDIA T1000 ou similar
################################################################################

set -e  # Sair se houver erro

echo ""
echo "============================================================================"
echo "  SETUP AUTOMÁTICO - FOCUS-PA LogLLM"
echo "============================================================================"
echo ""

# Verificar se conda está instalado
echo "[1/5] Verificando se Conda está instalado..."
if ! command -v conda &> /dev/null; then
    echo "[ERRO] Conda não encontrado!"
    echo "Por favor, instale Miniconda de: https://docs.conda.io/projects/miniconda/en/latest/"
    exit 1
fi
echo "[OK] Conda encontrado"
echo ""

# Criar ambiente conda
echo "[2/5] Criando ambiente conda 'focus-gpu' com Python 3.10..."
conda create -n focus-gpu python=3.10 -y || true
echo "[OK] Ambiente criado"
echo ""

# Ativar ambiente e instalar dependências
echo "[3/5] Ativando ambiente e instalando PyTorch com CUDA..."
eval "$(conda shell.bash hook)"
conda activate focus-gpu

# Instalar PyTorch com CUDA via conda
echo "Instalando PyTorch com CUDA..."
conda install pytorch::pytorch torchvision torchaudio pytorch-cuda=12.1 transformers -c pytorch -c nvidia -y || {
    echo "[ERRO] Falha ao instalar PyTorch"
    exit 1
}
echo "[OK] PyTorch com CUDA instalado"
echo ""

# Instalar dependências Python
echo "[4/5] Instalando dependências Python (pip)..."
echo "Instalando pandas, scikit-learn, e outras dependências..."
pip install -r requirements.txt || echo "[AVISO] Algumas dependências falharam, mas continuando..."
echo "[OK] Dependências instaladas"
echo ""

# Verificar GPU
echo "[5/5] Verificando acesso a GPU..."
python -c "import torch; print(f'GPU Disponível: {torch.cuda.is_available()}'); print(f'GPU: {torch.cuda.get_device_name(0) if torch.cuda.is_available() else \"N/A\"}'); print(f'CUDA Version: {torch.version.cuda}')" || echo "[AVISO] Falha na verificação de GPU"
echo ""

echo "============================================================================"
echo "  SETUP CONCLUÍDO COM SUCESSO!"
echo "============================================================================"
echo ""
echo "Para iniciar o treinamento, execute:"
echo "  conda activate focus-gpu"
echo "  python app/pipeline_offline/treino_logllm_monitored.py"
echo ""
echo "Estrutura esperada:"
echo "  - app/LogLLM/          : Modelo LogLLM"
echo "  - app/pipeline_offline/: Scripts de treinamento"
echo "  - models/              : Modelos treinados"
echo ""
