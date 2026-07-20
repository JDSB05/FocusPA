# Focuspa — LogLLM Anomaly Service

Pipeline SOC de dois estágios para deteção e investigação de anomalias em logs
Windows Sysmon (dataset LMD-2023), com interface web Flask.

```
Elasticsearch ──> LogLLM ──> Auditor ──> RCA (LLM via MCP) ──> Base de Dados
  (janelas       (deteta      (mede em    (investiga, pivota      (Anomalia +
   por host)      rápido)      tempo real)  e explica)             Investigação)
```

- **1.º estágio — LogLLM** (BERT + Llama-3-8B 4-bit + LoRA): lê janelas de 128
  logs do mesmo host e classifica `normal`/`anomalous` em ~1,5 s por ciclo.
- **2.º estágio — RCA** (`gemma4:26b` via Ollama + ferramentas MCP): investiga
  cada alerta como um analista L3 — pesquisa logs correlacionados no
  Elasticsearch (pivot obrigatório, dirigido por assinatura) e emite um
  relatório forense JSON com causa-raiz, severidade e TTPs MITRE.
- **Auditor**: compara as decisões com a verdade (labels) e imprime o resumo
  da sessão no Ctrl+C; cada investigação fica gravada no *flight recorder*
  (`metrics/rca_debug/*.jsonl`).

Ambos os modelos partilham uma única GPU (32 GB): LogLLM ~6,7 GB (NF4) +
gemma4:26b ~18 GB.

---

## Requisitos

- Windows com GPU NVIDIA (32 GB VRAM recomendados; driver CUDA 12.6+)
- [Miniconda/Anaconda](https://docs.conda.io) — o setup cria o env `focus-gpu`
- Docker Desktop (Elasticsearch, PostgreSQL, ChromaDB via `docker-compose.yml`)
- [Ollama](https://ollama.com) com o modelo do RCA: `ollama pull gemma4:26b`
- Pesos locais na raiz do projeto: `Meta-Llama-3-8B/` e `bert-base-uncased/`
  (+ adaptadores LoRA em `app/windows_dataset/resultados_lmd_final/`)

## Setup e arranque (launcher)

Tudo passa pelo launcher `setup/run.bat` (duplo clique ou executar num
terminal). Menu principal:

| Opção | O que faz |
|---|---|
| `1` Setup completo | Primeira vez: cria o env conda `focus-gpu`, instala PyTorch + `requirements.txt`, arranca o Docker (~20–30 min) |
| `A` Start all | Arranque diário: Docker + healthchecks + Ollama + MCP + Flask (+ daemon opcional) |
| `M` MCP Server | Só o servidor de ferramentas (porta 9400) — necessário para o chat e para o daemon |
| `6` Daemon de anomalias | O serviço de deteção/investigação em tempo real |
| `5` Flask Web | Interface web em `http://localhost:5000` |
| `3` Diagnóstico | Verifica Conda, GPU/CUDA, Docker, Postgres, Elasticsearch |

Arranque manual equivalente (env `focus-gpu` ativo, a partir da raiz):

```bat
python mcp_server.py                        REM ferramentas ES/Chroma (porta 9400)
python app/services/anomaly_service.py      REM daemon de deteção + RCA
python -m flask run                         REM interface web
```

O daemon termina com **Ctrl+C** e imprime o resumo da sessão (métricas dos
dois estágios, tempos por investigação, estratificação EoRS/EoHT).

### Variáveis de ambiente úteis

| Variável | Default | Para quê |
|---|---|---|
| `LLM_MODEL` | `gemma4:26b` | Modelo Ollama do RCA |
| `LLM_NUM_CTX` | `32768` | Contexto do RCA (49152 viável com folga de VRAM) |
| `SOC_MIN_PIVOTS` | `0` | `1` = guard: exige ≥1 pesquisa ES antes do relatório (**recomendado**) |
| `RCA_DRAIN_ON_EXIT` | `0` | `1` = drena a fila RCA no Ctrl+C (números limpos em testes curtos) |
| `LLM_TEMPERATURE` | `0.7` | Sampling do RCA (nunca 0.0 com thinking ativo) |

---

## Estrutura do projeto

```
Focuspa/
├── app/
│   ├── services/          anomaly_service (daemon), soc_investigator (RCA),
│   │                      audit_stats (Auditor), elastic, chroma_client
│   ├── controllers/       Flask (anomalias, investigações, policies, RAG/chat)
│   ├── LogLLM/            modelo (BERT+Llama+LoRA), train.py, eval.py,
│   │                      train_loo.py (experiência leave-one-host-out)
│   └── windows_dataset/   adaptadores LoRA treinados + test_lmd_split.csv
├── scripts/               análise offline (não tocam no serviço):
│   ├── analisar_rca_debug.py       diagnóstico do flight recorder
│   ├── analisar_qualidade_rca.py   qualidade dos relatórios (ancoragem, coerência…)
│   ├── analisar_metricas_llm.py    auditoria das métricas LLM (tokens/s reais)
│   ├── criar_politicas_seguranca.py  repõe as políticas NL no Chroma/BD + teste
│   ├── testar_rca_mitigacao.py     teste de regressão do relatório RCA
│   └── gerar_janelas_lmd.py        gera janelas de treino/teste a partir do LMD
├── metrics/rca_debug/     flight recorder: 1 JSONL por dia, 1 registo por investigação
├── LMD/                   dataset (CSV fonte + janelas de treino/teste geradas)
├── mcp_server.py          servidor MCP (es_log_search_tool, chroma_policy_search_tool)
├── reingest_lmd_index.py  ingestão do LMD no Elasticsearch (importado pelo mcp_server)
├── docker-compose.yml     Elasticsearch + PostgreSQL + ChromaDB
└── setup/                 launcher (run.bat) e scripts de instalação/diagnóstico
```

---

## Como acrescentar um novo dataset

O pipeline é agnóstico ao dataset desde que os logs cheguem ao Elasticsearch
com os campos Sysmon habituais (`EventID`, `Image`, `CommandLine`,
`TargetObject`, `Computer`, `SystemTime`, …) e uma label por evento para
auditoria (`Label`: 0=normal, 1/2=ataque).

1. **Ingerir no Elasticsearch** — adapta `reingest_lmd_index.py` (caminho do
   CSV, nome do índice, mapeamento de campos). O índice atual é
   `lmd-windows-logs-raw`.
2. **Gerar janelas de treino/teste** — `python scripts/gerar_janelas_lmd.py`
   agrupa os logs por host em janelas cronológicas de 128 eventos e cria
   `LMD_JANELAS_HOST_TRAIN.csv` / `LMD_JANELAS_HOST_TEST.csv` sem fuga de
   dados entre splits. Para outro dataset, ajusta os campos usados na função
   de semântica.
3. **Treinar/avaliar o LogLLM** — `app/LogLLM/train.py` (LoRA sobre os CSV
   novos) e `app/LogLLM/eval.py` (matriz de confusão + P/R/F1 no split de
   teste). Regra de ouro: valida sempre o F1 depois de qualquer mudança de
   quantização ou dataset.
4. **Apontar o daemon** — em `anomaly_service.py`, `INDEX_NAME` define o
   índice consumido em streaming; o resto (compressão de janelas, prompt do
   RCA, auditor) não precisa de mudanças.
5. **Rever o prompt SOC se o domínio mudar** — as regras forenses vivem no
   `SOC_L3_SYSTEM_PROMPT` (`app/services/soc_investigator.py`): baseline
   benigno, sinais duros e pesquisas de correlação dirigidas são específicos
   de telemetria Windows/Sysmon.

---

## Avaliação e auditoria

- **Resumo da sessão** (Ctrl+C no daemon): métricas dos dois estágios
  (Precisão/Recall/F1/Exatidão), pipeline global, estratificação por classe
  LMD (EoRS = ações do atacante; EoHT = atividade ambiente do ataque) e tempo
  de cada investigação, janela a janela.
- **`scripts/analisar_rca_debug.py`** — diagnóstico do flight recorder:
  erros por tipo, dump de investigações individuais, export CSV.
- **`scripts/analisar_qualidade_rca.py`** — qualidade da *fundamentação* dos
  relatórios, sem labels (funciona em produção): ancoragem das referências
  `#n` na evidência, coerência veredicto↔causa-raiz↔severidade, citação da
  pesquisa de correlação, cobertura de sinais duros, TTPs e idioma.
  Ex.: `python scripts/analisar_qualidade_rca.py --desde "2026-07-11 00:40"`.
- **`scripts/analisar_metricas_llm.py`** — auditoria das métricas de LLM:
  resumo do `metrics/llm_metrics.csv` por modelo/operação, tokens/s de geração
  reais por ronda do RCA (contadores nativos do Ollama, registados no flight
  recorder desde 2026-07-18) e verificação empírica estimativa vs contadores
  (`--modelo <nome>` para testar outro modelo; `--sem-live` para só análise).
- **`scripts/testar_rca_mitigacao.py`** — teste de regressão do relatório RCA:
  janela sintética de ataque (RDP + acesso ao LSASS) → investigação real →
  checklist automática (refs `#n`, causa raiz, mitigação `summary`+`steps`,
  quebra de política). Correr sempre que se alterar o prompt/schema do
  investigador. Requer MCP server e Ollama ativos.
- **`scripts/criar_politicas_seguranca.py`** — fonte reprodutível das políticas
  de segurança em linguagem natural (PT-PT): ingere os 6 documentos no Chroma
  (coleção `policies`) e na BD (idempotente; `--apagar` para recriar) e testa a
  identificação de quebra de políticas por retrieval semântico. Usar após
  recriar os contentores Chroma/Postgres.

Nota metodológica: as labels do LMD são imperfeitas nos extremos (janelas
"ambiente" 100% Label 1 nos hosts attackrange; fases reais de ataque com
Label 0) — reporta sempre métricas estratificadas por host e classe.

---

## Notas de hardware/VRAM

- O Llama-3-8B do LogLLM carrega em **4-bit NF4** (`app/LogLLM/model.py`) —
  qualidade validada idêntica a fp16 (F1 96,3 %) com ~6,7 GB em vez de ~16,7 GB.
- Deixa ~2 GB de folga na GPU: acima disso o driver WDDM derrama para RAM
  partilhada e a geração do RCA degrada silenciosamente.
- Um único worker RCA é deliberado: preserva a ordem cronológica e evita duas
  gerações concorrentes no mesmo Ollama (mais lentas do que em série).
