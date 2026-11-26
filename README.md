# Focuspa — LogLLM Anomaly Service

*[Versão em português](README.pt.md)*

A two-stage SOC pipeline that detects and investigates anomalies in Windows Sysmon
logs (LMD-2023 dataset), with a Flask web interface.

This is the prototype of my master's dissertation, *Cibersegurança na Administração
Pública com Large Language Models* (Cybersecurity in Public Administration with Large
Language Models), Master's in Computer Engineering, Escola Superior de Tecnologia e
Gestão de Viseu (ESTGV), Polytechnic University of Viseu, 2026. It aims to reduce the
workload of security analysts in public bodies, which produce more logs than their
teams can review. Every model runs locally, so no log leaves the organization.

<p align="center">
  <img src="docs/img/architecture.svg" alt="Architecture: the ten framework components, the two stages and the technology behind each component" width="100%">
</p>

- **Stage 1 — LogLLM** (BERT + Llama-3-8B 4-bit + LoRA): reads windows of 128
  logs from the same host and classifies them as `normal`/`anomalous` in ~1.5 s per cycle.
- **Stage 2 — RCA** (`gemma4:26b` via Ollama + MCP tools): investigates each
  alert like an L3 analyst. It searches for correlated logs in Elasticsearch
  (mandatory, signature-driven pivot) and emits a JSON forensic report with the
  root cause, severity and MITRE TTPs.
- **Auditor**: compares the decisions against the ground truth (labels) and
  prints the session summary on Ctrl+C. Every investigation is saved in the
  *flight recorder* (`logs/rca_debug/rca_YYYYMMDD.jsonl`, one record per
  investigation, with the prompt, the pivot trace, the verdict and the label).

Both models share a single 32 GB GPU: LogLLM ~6.7 GB (NF4) +
gemma4:26b **22.2 GB measured at runtime** (the nominal weight size, ~18 GB,
excludes the key/value cache and the buffers). The real headroom is ~1.6 GB.
See [docs/PITFALLS.md](docs/PITFALLS.md), because it is easy to exceed it without
noticing.

---

## Results

Measured on the LMD-2023 dataset. The full protocol and discussion are in the
dissertation.

| What | Result |
|---|---|
| Detector on the fixed test set (5,160 windows) | **F1 96.3%** for the anomalous class, specificity 98.9% |
| 4-bit quantization of the detector | F1 within 0.04 points of 16-bit, with 60% less memory (6.7 GB instead of 16.7 GB) |
| Investigator on real attacker actions (reference machine) | **97.2%** confirmed (69 of 71 windows) |
| Precision of the investigator's confirmations | 87.5% measured; **99.7%** after auditing the dataset's labelling errors |
| References to events in the forensic reports | **0.6%** point to an event that does not exist (29 of 4,694) |
| Continuous run (6 h 45 min, 739 investigations) | 1.7 s per detection cycle and 26.1 s per investigation; the queue never grew |

One result is negative, and it matters: trained on LMD-2023, the detector does not
generalize to a machine it never saw (leave-one-host-out). The
[migration section](#migrating-to-a-new-organization) explains the cause and the
retraining process designed for it.

## Tested hardware

| Component | Specification |
|---|---|
| CPU | Intel Core Ultra 9 285K |
| RAM | 64 GB DDR5 |
| GPU | NVIDIA RTX 5090, 32 GB VRAM |
| Operating system | Windows Server 2025 |

The two models run together on the same GPU and use about 29 GB of VRAM. With less
than ~30 GB they do not fit together: the investigator's model would have to be
smaller, or run on a second GPU.

---

## Documentation

This file is the entry point. Every folder with a life of its own has its own README,
and the working documents are in `analises/`. These documents are written in Portuguese.

| Document | What it answers |
|---|---|
| **[setup/docs/README.md](setup/docs/README.md)** | How to install and start for the first time |
| **[scripts/README.md](scripts/README.md)** | Which offline tool to use for each question: auditing, experiments, model, operations |
| **[migracao/README.md](migracao/README.md)** | How to adapt the system to a new organization, with one command |
| **[migracao/exemplo_relatorio.md](migracao/exemplo_relatorio.md)** | A real example of the migration output, to see the format before running it |
| **[analises/README.md](analises/README.md)** | Measured results of the migration runs |
| **[docs/PITFALLS.md](docs/PITFALLS.md)** | Problems that fail silently, and how to avoid them (in English) |

The `README.md` files inside `Meta-Llama-3-8B/`, `bert-base-uncased/`,
`app/LogLLM/` and `app/windows_dataset/*/` are third-party or auto-generated model
cards. They are not part of the project documentation.

---

## Requirements

- Windows with an NVIDIA GPU (32 GB VRAM recommended; CUDA 12.6+ driver)
- [Miniconda/Anaconda](https://docs.conda.io): the setup creates the `focus-gpu` env
- Docker Desktop (Elasticsearch, PostgreSQL, ChromaDB via `docker-compose.yml`)
- [Ollama](https://ollama.com) with the RCA model: `ollama pull gemma4:26b`
- Local weights in the project root: `Meta-Llama-3-8B/` and `bert-base-uncased/`
  (+ LoRA adapters in `app/windows_dataset/resultados_lmd_final/`)

## Setup and startup (launcher)

Everything goes through the `setup/run.bat` launcher (double-click it or run it in a
terminal). Main menu:

| Option | What it does |
|---|---|
| `1` Full setup | First time: creates the `focus-gpu` conda env, installs PyTorch + `requirements.txt`, starts Docker (~20–30 min) |
| `A` Start all | Daily startup: Docker + health checks + Ollama + MCP + Flask (+ optional daemon) |
| `M` MCP Server | Only the tool server (port 9400), required by the chat and by the daemon |
| `6` Anomaly daemon | The real-time detection/investigation service |
| `5` Flask Web | Web interface at `http://localhost:5000` |
| `3` Diagnostics | Checks Conda, GPU/CUDA, Docker, Postgres, Elasticsearch |

Equivalent manual startup (with the `focus-gpu` env active, from the project root):

```bat
python mcp_server.py                        REM ES/Chroma tools (port 9400)
python app/services/anomaly_service.py      REM detection + RCA daemon
python -m flask run                         REM web interface
```

The daemon stops with **Ctrl+C** and prints the session summary (metrics for both
stages, time per investigation, EoRS/EoHT stratification).

### Useful environment variables

The `app/.env` file has the active configuration at the top, followed by a commented
*template* with every variable. The **Settings** page of the web interface
(`/settings`) edits it safely and turns the daemon on and off, with detection of
orphaned instances.

| Variable | Active value | Purpose |
|---|---|---|
| `LLM_MODEL` | `gemma4:26b` | Ollama model used by the RCA |
| `LLM_NUM_CTX` | `32768` | RCA context size |
| `SOC_MIN_PIVOTS` | `1` | Guard: requires ≥1 Elasticsearch search before the report. **Essential**: in more than a thousand investigations the model never searched on its own initiative, and with a pivot the confirmation of real attacks rises to ~100% |
| `RCA_DRAIN_ON_EXIT` | `0` | `1` = drains the RCA queue on Ctrl+C (clean numbers in short tests) |
| `LLM_TEMPERATURE` | `0.7` | RCA sampling. **Never 0.0** with *thinking* enabled (causes loops and repetition collapse) |
| `LMD_WINDOW_OVERLAP` | `0` | Overlap between consecutive windows. Sessions with different values are not comparable |
| `CHAT_LLM_MODEL` | `gemma4:26b` | Model used by the web chat/RAG, independent of the RCA |
| `MCP_PORT` | `9400` | MCP server port. Allows one instance per index (used by the migration) |

---

## Project structure

```
Focuspa/
├── app/
│   ├── services/          anomaly_service (daemon), soc_investigator (RCA),
│   │                      audit_stats (Auditor), elastic, chroma_client
│   ├── controllers/       Flask (anomalies, investigations, policies, RAG/chat)
│   ├── LogLLM/            model (BERT+Llama+LoRA), train.py, eval.py,
│   │                      train_loo.py (leave-one-host-out experiment)
│   └── windows_dataset/   trained LoRA adapters + test_lmd_split.csv
├── migracao/              adaptation to a new organization (see its own section)
│   ├── migrar_tudo.py     orchestrator: one command does everything, with gates that decide
│   ├── migrar.py          only the local (CPU) phases: ingestion → queue
│   ├── ingestao.py        CSV/JSON/JSONL → windows, with automatic column detection
│   ├── detetor.py         one-class detector per machine, calibrated without labels
│   ├── gates.py           environment shortcut, trivial floor, coverage, consistency
│   ├── fila.py            novelty deduplication + uncertainty sampling
│   ├── rotular_rca.py     the investigator as a labeler, with an evidence filter
│   ├── assinaturas.py     the 22 ATT&CK signatures that serve as proof
│   ├── corpus.py          labels → training set, with a baseline audit
│   ├── treinar_lora.py    detector retraining (never overwrites the production model)
│   └── avaliar.py         AUC within each machine, with the controls alongside
├── scripts/               offline tools, grouped by purpose
│   │                      (they do not touch the service; see scripts/README.md)
│   ├── auditoria/         did the system do well what it said it did?
│   │                      flight recorder, report quality, real LLM metrics,
│   │                      false-positive audit
│   ├── experiencias/      the measurements behind the dissertation: environment
│   │                      shortcut, canonicalization ablation, trivial floor,
│   │                      one-class approach, continuous AUC, LOO training
│   ├── modelo/            prepare data, train and evaluate checkpoints
│   │                      (without destroying the production model or split)
│   └── operacao/          maintenance and regression: policies in Chroma, RCA
│                          report test, per-process RAM/VRAM monitor
├── exp_mlm/               experiment: MLM loss as an anomaly score
├── analises/              research, plans and measured results (not for
│                          policy documents, which go to uploads/)
├── logs/
│   ├── rca_debug/         flight recorder: 1 JSONL per day, 1 record per investigation
│   ├── daemon/            daemon output, with a timestamp on every line
│   ├── ablacao/           ablation results (CSV)
│   └── recursos/          RAM/VRAM monitoring
├── LMD/                   dataset (source CSV + generated train/test windows)
├── mcp_server.py          MCP server (es_log_search_tool, chroma_policy_search_tool)
├── reingest_lmd_index.py  LMD ingestion into Elasticsearch (imported by mcp_server)
├── docker-compose.yml     Elasticsearch + PostgreSQL + ChromaDB
└── setup/                 launcher (run.bat) and install/diagnostics scripts
```

---

## Migrating to a new organization

This is the difference between a research prototype and something deployable. The
detector trained on LMD-2023 does **not** generalize to machines it has never seen.
This was measured, and it is the most consequential result of the project. `migracao/`
exists to solve this without human labels: the **investigator labels the
organization's data on its own**, and the detector is retrained on those labels.

```bash
python migracao/migrar_tudo.py --logs "D:/company_logs" --empresa acme
```

One command chains everything: ingestion → machine profiling → one-class detector per
machine → gates → investigation queue → indexing into the *organization's*
Elasticsearch → startup of a dedicated MCP server → labeling by the investigator →
corpus → training → evaluation. It is **resumable**: an interruption during labeling,
which is the long phase, restarts at the next investigation.

Before spending GPU time, it is worth seeing what the gates say. This runs in ~30 s and
does not touch the GPU:

```bash
python migracao/migrar_tudo.py --logs "D:/company_logs" --empresa acme --so-gates
```

**Accepted formats**: `.csv`, `.json`, `.jsonl` and `.ndjson`, recursively. Column
names are detected automatically: `Computer`, `host.name` and `winlog.computer_name`
are recognized as the same thing. Real exports mix channels (Sysmon, Security,
PowerShell) whose **EventIDs collide**, so only Sysmon is read by default (`--canal`).
EVTX is not supported: convert it first with the collector.

### The gates decide, they don't just fail

A gate that only returns "failed" forces an intervention at every stumble and tempts
the operator to switch it off. One that only warns is useless, because the process
carries on and trains on garbage. Here every gate has a declared remediation and always
explains what it decided:

| Severity | What happens | Example |
|---|---|---|
| `ok` | proceeds | every machine has its own detector |
| `aviso` (warning) | proceeds; affects the interpretation, not the validity | environment shortcut at 87% → the aggregate AUC is no longer reportable |
| `corrig` (corrected) | failed, a safe correction exists, it is applied and logged | machine without a baseline → falls back to the trivial floor |
| `PARA` (stop) | training would produce a meaningless model | no machine has both classes |

The most important block is **both classes within the same machine**. If the attack
examples come from some machines and the normal ones from others, the model learns to
tell *machines* apart, and the result **looks excellent**: the first trial gave an
aggregate AUC of 0.9021, with 0.33 and 0.57 within each machine, that is, chance.
There is also the **budget** gate, which converts the queue into GPU hours before
spending them (measured rate: 110 investigations per hour).

No condition that invalidates the result can be bypassed by default. `--forcar`
exists for experimentation, and its use is recorded in the report.

### The piece that makes this viable: baseline verification

The whole method assumes that the initial collection period is routine activity. If a
machine was compromised during that collection, the detector learns the attack as
normal and the training set is poisoned, **and no text statistic notices it**. The
solution is to have the investigator analyse a sample of the baseline itself: if it
confirms attacks with hard evidence in more than 10% of the windows, the machine is no
longer used as a source of normal examples.

This effect decides everything else. On the same set of investigations:

| Corpus construction rule | Agreement of the automatic labels with the ground truth |
|---|---|
| accept every verdict backed by evidence | 42.4% |
| + exclude machines with an inconsistent baseline | 48.8% |
| **+ baseline verification by the investigator** | **99.3%** |

### What was measured, including what did not work

- The automatic labels reach **99.3%** agreement with the ground truth, with no
  human intervention.
- Starting from the existing adapters is essential: with a 180-window corpus,
  retraining from LMD gives **AUC 0.8093** within the machine and 95.4% recall;
  training from scratch gives **0.4554**, indistinguishable from chance.
- Cost: retraining on 180 windows takes **1.3 min**; training LMD's 20,936 windows
  from scratch takes **33.9 min**. The bottleneck is **not** training, it is labeling.
- **The resulting model does not yet meet the adoption criterion**: within the machine
  that matters it reaches 0.8093 against 0.9381 for the trivial floor. The causes are
  the size of the training set (13 attack windows in training, a single machine with
  both classes), not the method.

Full details in `migracao/README.md` and `analises/resultado_ciclo_migracao.md`.

---

## Method rule: the trivial floor

Discovered while auditing the one-class approach, and now applied to the whole
project: the **compression ratio** of a window (compressed bits per character, with no
training, no vocabulary and no GPU) separates attack from benign with an AUC of 0.761
to 0.950 on every machine and split that has both classes. That is more than any model
measured here.

It is not a detector: it does not say which attack happened, it does not locate the
root cause and it does not feed the second stage. But it is the **floor**:

> No AUC is reportable without the trivial controls alongside it, on the same windows.
> A model that does not beat them contributes no representation at all: it is
> rediscovering the shape of the window.

`python scripts/experiencias/controlo_trivial.py` prints them. It is the same principle
as the negative control that `auditar_fp_rca.py` already printed for the audit.

---

## How to add a new dataset

The pipeline is dataset-agnostic as long as the logs reach Elasticsearch with the usual
Sysmon fields (`EventID`, `Image`, `CommandLine`, `TargetObject`, `Computer`,
`SystemTime`, …) and a per-event label for auditing (`Label`: 0=normal, 1/2=attack).

1. **Ingest into Elasticsearch**: adapt `reingest_lmd_index.py` (CSV path, index name,
   field mapping). The current index is `lmd-windows-logs-raw`.
2. **Generate train/test windows**: `python scripts/modelo/gerar_janelas_lmd.py`
   groups the logs by host into chronological windows of 128 events and creates
   `LMD_JANELAS_HOST_TRAIN.csv` / `LMD_JANELAS_HOST_TEST.csv` with no data leakage
   between splits. For another dataset, adjust the fields used in the semantics
   function.
3. **Train/evaluate LogLLM**: `app/LogLLM/train.py` (LoRA on the new CSVs) and
   `app/LogLLM/eval.py` (confusion matrix + P/R/F1 on the test split). Golden rule:
   always validate the F1 after any change to quantization or dataset.
4. **Point the daemon at it**: in `anomaly_service.py`, `INDEX_NAME` defines the index
   consumed in streaming. The rest (window compression, RCA prompt, auditor) needs no
   changes.
5. **Review the SOC prompt if the domain changes**: the forensic rules live in
   `SOC_L3_SYSTEM_PROMPT` (`app/services/soc_investigator.py`). The benign baseline,
   hard signals and directed correlation searches are specific to Windows/Sysmon
   telemetry.

---

## Evaluation and auditing

- **Session summary** (Ctrl+C on the daemon): metrics for both stages
  (Precision/Recall/F1/Accuracy), the overall pipeline, stratification by LMD class
  (EoRS = attacker actions; EoHT = ambient activity during the attack) and the time of
  each investigation, window by window.
- **`scripts/auditoria/analisar_rca_debug.py`**: flight recorder diagnostics: errors
  by type, dump of individual investigations, CSV export.
- **`scripts/auditoria/analisar_qualidade_rca.py`**: quality of the reports'
  *grounding*, without labels (works in production): anchoring of the `#n` references
  in the evidence, verdict↔root cause↔severity consistency, citation of the
  correlation search, coverage of hard signals, TTPs and language.
  E.g.: `python scripts/auditoria/analisar_qualidade_rca.py --desde "2026-07-11 00:40"`.
- **`scripts/auditoria/analisar_metricas_llm.py`**: LLM metrics audit: summary of
  `metrics/llm_metrics.csv` by model/operation, real generation tokens/s per RCA round
  (native Ollama counters, recorded in the flight recorder since 2026-07-18) and an
  empirical check of estimates vs counters (`--modelo <name>` to test another model;
  `--sem-live` for analysis only).
- **`scripts/operacao/testar_rca_mitigacao.py`**: regression test for the RCA report:
  synthetic attack window (RDP + LSASS access) → real investigation → automatic
  checklist (`#n` refs, root cause, mitigation `summary`+`steps`, policy breach). Run
  it whenever the investigator's prompt/schema changes. Requires the MCP server and
  Ollama to be running.
- **`scripts/operacao/criar_politicas_seguranca.py`**: reproducible source of the
  natural-language security policies (in Portuguese): ingests the 6 documents into
  Chroma (`policies` collection) and the database (idempotent; `--apagar` to recreate)
  and tests policy-breach identification by semantic retrieval. Use it after
  recreating the Chroma/Postgres containers.

Methodological note: the LMD labels are imperfect at the extremes ("ambient" windows
that are 100% Label 1 on the attackrange hosts; real attack phases with Label 0).
Always report metrics stratified by host and class.

---

## Detector reproducibility

The reported performance does not depend on the distributed checkpoint. Training was
repeated from scratch, with the same code, the same 20,936 windows and the same test
split:

| Checkpoint | TN/FP/FN/TP | Precision | Recall | F1 (anomaly) |
|---|---|---|---|---|
| Production | 4,044/47/32/1,037 | 95.66% | 97.01% | **96.33%** |
| Independent retraining | 4,040/51/30/1,039 | 95.32% | 97.19% | **96.25%** |

Twelve windows differ out of 5,160 (0.12%). The residual variation, despite the fixed
seed, comes from the non-determinism of backpropagation operations on the GPU.

```bash
python scripts/modelo/retreinar_logllm_verificacao.py --saida resultados_verificacao
python scripts/modelo/avaliar_checkpoint.py --modelo resultados_verificacao
```

---

## Hardware/VRAM notes

- LogLLM's Llama-3-8B loads in **4-bit NF4** (`app/LogLLM/model.py`). Its quality was
  validated as identical to fp16 (F1 96.3%) with ~6.7 GB instead of ~16.7 GB. Without
  quantization, the two models would not fit on the same GPU.
- The real headroom is **~1.6 GB**: beyond that, the WDDM driver spills into shared
  RAM and RCA generation degrades silently (see [docs/PITFALLS.md](docs/PITFALLS.md)).
- A single RCA worker is deliberate: it preserves chronological order and avoids two
  concurrent generations on the same Ollama instance (slower than running them in
  series).
- `python scripts/operacao/diagnostico_ram_vram.py` monitors RAM and VRAM **per
  process** (through Windows counters, not `nvidia-smi`, which does not report them
  under WDDM) and detects spills and duplicate daemons.

---

## Author and citation

**Jesús Manuel dos Santos Betancourt**, ESTGV, Polytechnic University of Viseu.
Supervised by João Pedro Menoita Henriques and co-supervised by Filipe Manuel Simões
Caldeira.

```bibtex
@mastersthesis{Betancourt2026,
  author = {Betancourt, Jes{\'u}s Manuel dos Santos},
  title  = {Ciberseguran{\c{c}}a na Administra{\c{c}}{\~a}o P{\'u}blica com Large Language Models},
  school = {Escola Superior de Tecnologia e Gest{\~a}o de Viseu, Universidade Polit{\'e}cnica de Viseu},
  year   = {2026}
}
```

This work builds on:

- **LMD-2023**: C. Smiliotopoulos, G. Kambourakis and K. Barbatsalou, *On the detection
  of lateral movement through supervised machine learning and an open-source tool to
  create turnkey datasets from Sysmon logs*, International Journal of Information
  Security, 22, 1893-1919, 2023. DOI 10.1007/s10207-023-00725-8.
- **LogLLM**: W. Guan, J. Cao, S. Qian, J. Gao and C. Ouyang, *LogLLM: Log-based
  Anomaly Detection Using Large Language Models*, arXiv:2411.08561, 2024. The detector adapts its
  reference implementation (MIT license).

The model weights (Meta-Llama-3-8B, bert-base-uncased, gemma4:26b) are not included in
this repository and are subject to their own licenses.
