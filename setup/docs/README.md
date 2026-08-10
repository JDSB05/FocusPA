# FOCUSPA SETUP - Guia Rápido

[← README do projeto](../../README.md) · [scripts/](../../scripts/README.md) · [migracao/](../../migracao/README.md)

## 🚀 Como Começar

### Primeira Vez (Setup Completo)

```powershell
# 1. Abrir PowerShell como Administrator
# 2. Navegar para a pasta Focuspa
cd C:\Users\[seu-username]\Documents\Focuspa

# 3. Executar o launcher
.\setup\run.bat

# 4. Escolher opção [1] "Setup Completo"
# 5. Aguardar 20-30 minutos
```

### Uso Diário (Rápido)

```powershell
cd C:\Users\[seu-username]\Documents\Focuspa
.\setup\run.bat

# Escolher:
# [2] Quick Start - Ativa environment
# [5] Flask Web - Inicia aplicação web
# [6] Daemon - Inicia detector de anomalias
```

### Verificar Status

```powershell
.\setup\run.bat
# Escolher [3] Diagnóstico
```

---

## 📁 Estrutura de Ficheiros

```
Focuspa/
├── setup/
│   ├── run.bat                 ← EXECUTAR ISTO
│   ├── scripts/
│   │   ├── setup.bat           (instalação completa)
│   │   ├── quick-start.bat     (ativar ambiente)
│   │   ├── diagnose.bat        (verificar status)
│   │   └── docker-manager.bat  (controlar Docker)
│   └── docs/
│       └── README.md           (este ficheiro)
│
├── app/                        (aplicação principal)
├── docker-compose.yml          (Docker config)
├── requirements.txt            (dependências Python)
└── ...
```

---

## 🎯 Menu Principal (setup/run.bat)

```
[1] ⚙️  SETUP COMPLETO
    - Instalação completa (primeira vez)
    - Cria environment Conda
    - Instala PyTorch, dependências
    - Inicia Docker
    - Tempo: 20-30 minutos

[2] 🚀 QUICK START
    - Ativa environment em 5 segundos
    - Abre shell interactiva

[3] 🔍 DIAGNÓSTICO
    - Verifica 10 componentes
    - Mostra status colorido
    - Identifica problemas

[4] 🐳 DOCKER MANAGER
    - Iniciar/parar services
    - Ver logs
    - Gerenciar volumes

[5] 🌐 FLASK WEB
    - Inicia aplicação web
    - Acesso: http://localhost:5000

[6] 🔔 DAEMON ANOMALIAS
    - Inicia detector de anomalias
    - Monitora HDFS logs

[7] 📖 DOCUMENTAÇÃO
    - Abre este ficheiro

[8] 🔧 GPU INFO
    - Mostra informação GPU

[9] 💻 SHELL FOCUSPA
    - Terminal com environment ativo

[0] ❌ SAIR
```

---

## ⚙️ Script de Setup (setup/scripts/setup.bat)

Instala automaticamente:

```
[1/10] Verificar Conda
[2/10] Definir variáveis ambiente
[3/10] Aceitar TOS Conda
[4/10] Criar environment focus-gpu (Python 3.11)
[5/10] Instalar PyTorch 2.7.1+cu126 (~10 min)
[6/10] Instalar Deep Learning deps
[7/10] Instalar Flask/RAG/DB deps
[8/10] Instalar requirements.txt
[9/10] Verificar GPU/CUDA
[10/10] Iniciar Docker Compose
```

**Resultado:**
- ✅ Environment `focus-gpu` criado
- ✅ PyTorch com CUDA
- ✅ 50+ dependências instaladas
- ✅ Docker services iniciados

---

## 🔧 Pré-requisitos

### Obrigatório
- **Conda** (Miniconda ou Anaconda)
  - Download: https://docs.conda.io/projects/miniconda/en/latest/
- **NVIDIA GPU** com drivers CUDA 12.6+
- **Internet** (5-10GB de downloads)

### Opcional
- **Docker Desktop** (para PostgreSQL e ElasticSearch)
  - Download: https://www.docker.com/products/docker-desktop

---

## 🆘 Troubleshooting

### Conda não encontrado

```powershell
# Solução 1: Instalar Miniconda
# Download: https://docs.conda.io/projects/miniconda/en/latest/

# Solução 2: Reabrir terminal como Administrator
# Solução 3: Adicionar ao PATH manualmente
```

### PyTorch falha

```powershell
# O script tenta automaticamente cu121 se cu126 falhar
# Se persistir:
conda remove -n focus-gpu --all -y
# Depois reexecute: .\setup\run.bat [1]
```

### GPU não detectada

```powershell
# Verificar drivers
nvidia-smi

# Atualizar drivers
# https://www.nvidia.com/Download/driverDetails.aspx

# Verificar CUDA
python -c "import torch; print(torch.cuda.is_available())"
```

### Docker não inicia

```powershell
# Verificar se Docker Desktop está ativo
docker ps

# Ver logs
docker-compose logs

# Limpar
docker system prune -a
```

---

## 📊 Dependências Instaladas

| Componente | Versão |
|-----------|--------|
| Python | 3.11 |
| PyTorch | 2.7.1+cu126 |
| CUDA | 12.6+ |
| Transformers | 4.45.2 |
| Flask | 3.1.3 |
| SQLAlchemy | 2.0.50 |
| Elasticsearch | 8.14.0 |
| PostgreSQL | 15 (Docker) |

---

## 🚀 Após Setup Bem-sucedido

```powershell
# 1. Verificar GPU
python -c "import torch; print(torch.cuda.is_available())"
# Deve mostrar: True

# 2. Testar Flask
python -m flask run
# Acesse: http://localhost:5000

# 3. Testar Daemon
python app/services/anomaly_service.py

# 4. Ver Docker status
docker-compose ps
```

---

## 📞 Suporte

1. Execute: `.\setup\run.bat` [3] Diagnóstico
2. Verifique o relatório
3. Consulte esta documentação (seção Troubleshooting)
4. Reexecute setup se necessário

---

**Última atualização:** Junho 2024
**Status:** Production-ready ✅
