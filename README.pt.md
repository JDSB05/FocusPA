# Focuspa — LogLLM Anomaly Service

*[English version](README.md)*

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
  (`logs/rca_debug/rca_AAAAMMDD.jsonl` — um registo por investigação, com
  prompt, trace dos pivots, veredicto e label).

Ambos os modelos partilham uma única GPU de 32 GB: LogLLM ~6,7 GB (NF4) +
gemma4:26b **22,2 GB medidos em execução** (o valor nominal dos pesos, ~18 GB,
exclui a *cache* de chaves/valores e os *buffers*). A folga real é de ~1,6 GB —
ver as armadilhas no fim deste ficheiro, porque é fácil ultrapassá-la sem dar
por isso.

---

## Documentação

Este ficheiro é o ponto de entrada. Cada pasta com vida própria tem o seu README, e os
documentos de trabalho estão em `analises/`.

| Documento | O que responde |
|---|---|
| **[setup/docs/README.md](setup/docs/README.md)** | Como instalar e arrancar pela primeira vez |
| **[scripts/README.md](scripts/README.md)** | Que ferramenta offline usar para cada pergunta — auditoria, experiências, modelo, operação |
| **[migracao/README.md](migracao/README.md)** | Como adaptar o sistema a uma organização nova, num comando |
| **[migracao/exemplo_relatorio.md](migracao/exemplo_relatorio.md)** | Exemplo real da saída da migração, para ver o formato antes de correr |
| **[analises/README.md](analises/README.md)** | Resultados medidos da execução da migração |

Os `README.md` dentro de `Meta-Llama-3-8B/`, `bert-base-uncased/`,
`app/LogLLM/` e `app/windows_dataset/*/` são cartões de modelo de terceiros ou gerados
automaticamente — não fazem parte da documentação do projeto.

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

O ficheiro `app/.env` tem a configuração ativa no topo e, a seguir, um *template*
comentado com todas as variáveis. A página **Configurações** da interface web
(`/settings`) edita-o em segurança e liga/desliga o daemon, com deteção de
instâncias órfãs.

| Variável | Valor ativo | Para quê |
|---|---|---|
| `LLM_MODEL` | `gemma4:26b` | Modelo Ollama do RCA |
| `LLM_NUM_CTX` | `32768` | Contexto do RCA |
| `SOC_MIN_PIVOTS` | `1` | Guard: exige ≥1 pesquisa no ES antes do relatório. **Indispensável** — em mais de mil investigações o modelo nunca pesquisou por iniciativa própria, e com pivot a confirmação de ataques reais sobe para ~100 % |
| `RCA_DRAIN_ON_EXIT` | `0` | `1` = drena a fila RCA no Ctrl+C (números limpos em testes curtos) |
| `LLM_TEMPERATURE` | `0.7` | Sampling do RCA — **nunca 0.0** com *thinking* ativo (provoca ciclos e colapso de repetição) |
| `LMD_WINDOW_OVERLAP` | `0` | Sobreposição entre janelas consecutivas. Sessões com valores diferentes não são comparáveis |
| `CHAT_LLM_MODEL` | `gemma4:26b` | Modelo do chat/RAG da web, independente do RCA |
| `MCP_PORT` | `9400` | Porta do servidor MCP. Permite uma instância por índice (usado na migração) |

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
├── migracao/              adaptação a uma organização nova (ver secção própria)
│   ├── migrar_tudo.py     orquestrador: um comando faz tudo, com gates que decidem
│   ├── migrar.py          só as fases locais (CPU): ingestão → fila
│   ├── ingestao.py        CSV/JSON/JSONL → janelas, com deteção automática de colunas
│   ├── detetor.py         detetor de uma classe por máquina, calibrado sem rótulos
│   ├── gates.py           atalho de ambiente, piso trivial, cobertura, coerência
│   ├── fila.py            deduplicação por novidade + amostragem por incerteza
│   ├── rotular_rca.py     o investigador como rotulador, com filtro de evidência
│   ├── assinaturas.py     as 22 assinaturas ATT&CK que servem de prova
│   ├── corpus.py          rótulos → conjunto de treino, com auditoria da linha de base
│   ├── treinar_lora.py    readaptação do detetor (nunca sobrepõe o modelo de produção)
│   └── avaliar.py         AUC dentro de cada máquina, com os controlos ao lado
├── scripts/               ferramentas offline, agrupadas por propósito
│   │                      (não tocam no serviço — ver scripts/README.md)
│   ├── auditoria/         o sistema fez bem o que disse que fez?
│   │                      flight recorder, qualidade dos relatórios, métricas
│   │                      de LLM reais, auditoria dos falsos positivos
│   ├── experiencias/      as medições que sustentam a dissertação: atalho de
│   │                      ambiente, ablação da canonicalização, piso trivial,
│   │                      via de uma classe, AUC contínua, treinos LOO
│   ├── modelo/            preparar dados, treinar e avaliar pontos de controlo
│   │                      (sem destruir o modelo nem a partição de produção)
│   └── operacao/          manutenção e regressão: políticas no Chroma, teste do
│                          relatório RCA, monitor de RAM/VRAM por processo
├── exp_mlm/               experiência: perda de MLM como pontuação de anomalia
├── analises/              investigação, planos e resultados medidos (não é para
│                          documentos de políticas — esses vão para uploads/)
├── logs/
│   ├── rca_debug/         flight recorder: 1 JSONL por dia, 1 registo por investigação
│   ├── daemon/            saída do daemon, com data-hora em cada linha
│   ├── ablacao/           resultados das ablações (CSV)
│   └── recursos/          monitorização de RAM/VRAM
├── LMD/                   dataset (CSV fonte + janelas de treino/teste geradas)
├── mcp_server.py          servidor MCP (es_log_search_tool, chroma_policy_search_tool)
├── reingest_lmd_index.py  ingestão do LMD no Elasticsearch (importado pelo mcp_server)
├── docker-compose.yml     Elasticsearch + PostgreSQL + ChromaDB
└── setup/                 launcher (run.bat) e scripts de instalação/diagnóstico
```

---

## Migrar para uma organização nova

Esta é a diferença entre um protótipo de investigação e uma coisa implantável. O
detetor treinado no LMD-2023 **não** generaliza para máquinas que nunca viu — foi
medido, e é o resultado mais consequente do projeto. A `migracao/` existe para
resolver isso sem exigir rótulos humanos: o **investigador rotula por si** os dados
da organização, e o detetor é readaptado sobre esses rótulos.

```bash
python migracao/migrar_tudo.py --logs "D:/logs_empresa" --empresa acme
```

Um comando encadeia tudo: ingestão → perfil das máquinas → detetor de uma classe por
máquina → gates → fila de investigação → indexação no Elasticsearch *da organização* →
arranque de um servidor MCP dedicado → rotulagem pelo investigador → corpus → treino →
avaliação. É **retomável**: uma interrupção na rotulagem, que é a fase longa, recomeça
na investigação seguinte.

Antes de gastar GPU, convém ver o que os gates dizem — corre em ~30 s e não toca na
placa:

```bash
python migracao/migrar_tudo.py --logs "D:/logs_empresa" --empresa acme --so-gates
```

**Formatos aceites**: `.csv`, `.json`, `.jsonl` e `.ndjson`, recursivamente. Os nomes
das colunas são detetados sozinhos — `Computer`, `host.name` e `winlog.computer_name`
são reconhecidos como a mesma coisa. Exportações reais misturam canais (Sysmon,
Security, PowerShell) cujos **EventID colidem**, pelo que só o Sysmon é lido por
omissão (`--canal`). EVTX não é suportado: converter primeiro com o coletor.

### Os gates decidem, não se limitam a falhar

Um gate que só devolve "reprovado" obriga a intervir a cada tropeço e tenta o operador
a desligá-lo; um que só avisa não serve para nada, porque o processo continua e
treina-se sobre lixo. Aqui cada gate tem uma remediação declarada e explica sempre o
que decidiu:

| Severidade | O que acontece | Exemplo |
|---|---|---|
| `ok` | prossegue | todas as máquinas têm detetor próprio |
| `aviso` | prossegue; afeta a interpretação, não a validade | atalho de ambiente a 87 % → a AUC agregada deixa de ser reportável |
| `corrig` | falhou, há correção segura, é aplicada e registada | máquina sem linha de base → passa a usar o piso trivial |
| `PARA` | treinar produziria um modelo sem significado | nenhuma máquina com as duas classes |

O bloqueio mais importante é o **duas classes dentro da mesma máquina**. Se os exemplos
de ataque vierem de umas máquinas e os normais de outras, o modelo aprende a distinguir
*máquinas* — e o resultado **parece excelente**: no primeiro ensaio deu AUC agregada de
0,9021 com 0,33 e 0,57 dentro de cada máquina, ou seja, acaso. Há também o do
**orçamento**, que traduz a fila em horas de GPU antes de as gastar (ritmo medido: 110
investigações por hora).

Nenhuma condição que invalide o resultado é contornável por omissão. O `--forcar`
existe para experimentação e fica registado no relatório que foi usado.

### A peça que torna isto viável: a verificação da linha de base

Todo o método assume que o período inicial de recolha é rotina. Se uma máquina esteve
comprometida durante essa recolha, o detetor aprende o ataque como normal e o conjunto
fica envenenado — **e nenhuma estatística do texto dá por isso**. A solução é mandar o
investigador analisar uma amostra da própria linha de base: se confirmar ataques com
evidência dura em mais de 10 % das janelas, a máquina deixa de ser fonte de exemplos
normais.

O efeito é o que decide tudo o resto. Sobre o mesmo conjunto de investigações:

| Regra de construção do corpus | Concordância dos rótulos automáticos com a verdade |
|---|---|
| aceitar todos os veredictos com evidência | 42,4 % |
| + excluir máquinas com linha de base incoerente | 48,8 % |
| **+ verificação da linha de base pelo investigador** | **99,3 %** |

### O que está medido, incluindo o que não funcionou

- Os rótulos automáticos chegam a **99,3 %** de concordância com a verdade, sem
  intervenção humana.
- Partir dos adaptadores existentes é essencial: com um corpus de 180 janelas,
  readaptar a partir do LMD dá **AUC 0,8093** dentro da máquina e 95,4 % de
  sensibilidade; treinar de raiz dá **0,4554**, indistinguível do acaso.
- Custo: readaptar 180 janelas demora **1,3 min**; treinar de raiz as 20 936 do LMD
  demora **33,9 min**. O estrangulamento **não** é o treino — é a rotulagem.
- **O modelo resultante ainda não atinge o critério de adoção**: dentro da máquina que
  interessa fica em 0,8093 contra 0,9381 do piso trivial. As causas são de dimensão do
  conjunto (13 janelas de ataque no treino, uma só máquina com ambas as classes), não
  de método.

Detalhe completo em `migracao/README.md` e `analises/resultado_ciclo_migracao.md`.

---

## Regra de método: o piso trivial

Descoberto ao auditar a via de uma classe, e passou a valer para todo o projeto: a
**razão de compressão** de uma janela — bits comprimidos por caráter, sem treino, sem
vocabulário, sem GPU — separa ataque de benigno com AUC de 0,761 a 0,950 em todas as
máquinas e partições com as duas classes. É mais do que qualquer modelo medido aqui.

Não é um detetor: não diz que ataque ocorreu, não localiza a causa-raiz e não alimenta
o segundo estágio. Mas é o **piso**:

> Nenhuma AUC é reportável sem os controlos triviais ao lado, nas mesmas janelas. Um
> modelo que não os bata não está a contribuir representação nenhuma — está a
> redescobrir a forma da janela.

`python scripts/experiencias/controlo_trivial.py` imprime-os. É o mesmo princípio do controlo
negativo que o `auditar_fp_rca.py` já imprimia para a auditoria.

---

## Como acrescentar um novo dataset

O pipeline é agnóstico ao dataset desde que os logs cheguem ao Elasticsearch
com os campos Sysmon habituais (`EventID`, `Image`, `CommandLine`,
`TargetObject`, `Computer`, `SystemTime`, …) e uma label por evento para
auditoria (`Label`: 0=normal, 1/2=ataque).

1. **Ingerir no Elasticsearch** — adapta `reingest_lmd_index.py` (caminho do
   CSV, nome do índice, mapeamento de campos). O índice atual é
   `lmd-windows-logs-raw`.
2. **Gerar janelas de treino/teste** — `python scripts/modelo/gerar_janelas_lmd.py`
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
- **`scripts/auditoria/analisar_rca_debug.py`** — diagnóstico do flight recorder:
  erros por tipo, dump de investigações individuais, export CSV.
- **`scripts/auditoria/analisar_qualidade_rca.py`** — qualidade da *fundamentação* dos
  relatórios, sem labels (funciona em produção): ancoragem das referências
  `#n` na evidência, coerência veredicto↔causa-raiz↔severidade, citação da
  pesquisa de correlação, cobertura de sinais duros, TTPs e idioma.
  Ex.: `python scripts/auditoria/analisar_qualidade_rca.py --desde "2026-07-11 00:40"`.
- **`scripts/auditoria/analisar_metricas_llm.py`** — auditoria das métricas de LLM:
  resumo do `metrics/llm_metrics.csv` por modelo/operação, tokens/s de geração
  reais por ronda do RCA (contadores nativos do Ollama, registados no flight
  recorder desde 2026-07-18) e verificação empírica estimativa vs contadores
  (`--modelo <nome>` para testar outro modelo; `--sem-live` para só análise).
- **`scripts/operacao/testar_rca_mitigacao.py`** — teste de regressão do relatório RCA:
  janela sintética de ataque (RDP + acesso ao LSASS) → investigação real →
  checklist automática (refs `#n`, causa raiz, mitigação `summary`+`steps`,
  quebra de política). Correr sempre que se alterar o prompt/schema do
  investigador. Requer MCP server e Ollama ativos.
- **`scripts/operacao/criar_politicas_seguranca.py`** — fonte reprodutível das políticas
  de segurança em linguagem natural (PT-PT): ingere os 6 documentos no Chroma
  (coleção `policies`) e na BD (idempotente; `--apagar` para recriar) e testa a
  identificação de quebra de políticas por retrieval semântico. Usar após
  recriar os contentores Chroma/Postgres.

Nota metodológica: as labels do LMD são imperfeitas nos extremos (janelas
"ambiente" 100% Label 1 nos hosts attackrange; fases reais de ataque com
Label 0) — reporta sempre métricas estratificadas por host e classe.

---

## Reprodutibilidade do detetor

O desempenho reportado não depende do ponto de controlo distribuído. O treino foi
repetido de raiz, com o mesmo código, as mesmas 20 936 janelas e a mesma partição de
teste:

| Ponto de controlo | VN/FP/FN/VP | Precisão | Sensibilidade | F1 (anomalia) |
|---|---|---|---|---|
| Produção | 4044/47/32/1037 | 95,66 % | 97,01 % | **96,33 %** |
| Re-treino independente | 4040/51/30/1039 | 95,32 % | 97,19 % | **96,25 %** |

Doze janelas de diferença em 5 160 (0,12 %). A variação residual, apesar da semente
fixa, vem do não-determinismo das operações de retropropagação na GPU.

```bash
python scripts/modelo/retreinar_logllm_verificacao.py --saida resultados_verificacao
python scripts/modelo/avaliar_checkpoint.py --modelo resultados_verificacao
```

---

## Armadilhas conhecidas

Todas foram encontradas a sério, e nenhuma dá erro visível — é por isso que estão aqui.

**Nunca correr `python app/LogLLM/train.py` diretamente.** O bloco principal reescreve
os adaptadores de produção **e** o `test_lmd_split.csv`, ou seja, o modelo e a partição
de teste sobre a qual tudo foi medido. Usar os dois scripts da secção anterior, que
escrevem noutra pasta e recusam `resultados_lmd_final` como destino.

**Dois daemons em simultâneo destroem o desempenho em silêncio.** Cada um carrega o
LogLLM (~6,7 GB); com a gemma a 22,2 GB, o pedido excede os 32 GB e o driver WDDM
desloca parte dos pesos para RAM partilhada. Medido: geração de 186,7 para **0,9
tok/s**, investigação de 26 s para **89 minutos**, zero erros no registo. O `/api/ps`
do Ollama **mente** (reporta a alocação pedida). O sinal fiável é
`(Get-Counter '\GPU Process Memory(*)\Shared Usage')`: se o `llama-server` tiver algo
acima de zero, já está degradado. A página `/settings` tem um guard de instância única
e deteta processos órfãos.

**O Ollama não larga a VRAM a pedido.** Nem `keep_alive: 0` nem `ollama stop` libertam
o `llama-server.exe`, que volta a arrancar. Para libertar a placa antes de um treino é
preciso terminar `ollama.exe`, `ollama app.exe` e `llama-server.exe`, e repor o serviço
depois.

**O `eval.py` rebenta na consola do Windows** com `UnicodeEncodeError` — há um emoji
num `print` e a consola é cp1252. Correr com `PYTHONUTF8=1 PYTHONIOENCODING=utf-8`.
Vale para qualquer script com acentos ou símbolos.

**O `.env` não tolera BOM.** O `Out-File`/`Set-Content` do PowerShell 5.1 escreve BOM
mesmo com `-Encoding utf8`, e o leitor de `.env` interpreta-o como parte da primeira
chave. Editar com `[IO.File]::WriteAllText` ou pela página `/settings`.

**Ficheiros com `[` e `]` no nome** (os CSV do LMD) exigem `-LiteralPath` no
`Test-Path`/`Remove-Item`.

**Sessões que atravessam a meia-noite** ficam repartidas por dois JSONL do *flight
recorder* — qualquer análise tem de ler ambos.

**Em testes curtos**, definir `RCA_DRAIN_ON_EXIT=1` antes do Ctrl+C: caso contrário as
investigações que ficaram na fila contam como falhas e o recall do resumo sai
penalizado sem razão.

---

## Notas de hardware/VRAM

- O Llama-3-8B do LogLLM carrega em **4-bit NF4** (`app/LogLLM/model.py`) —
  qualidade validada idêntica a fp16 (F1 96,3 %) com ~6,7 GB em vez de ~16,7 GB.
  Sem quantização, os dois modelos não caberiam na mesma placa.
- A folga real é de **~1,6 GB**: acima disso o driver WDDM derrama para RAM
  partilhada e a geração do RCA degrada silenciosamente (ver armadilhas).
- Um único worker RCA é deliberado: preserva a ordem cronológica e evita duas
  gerações concorrentes no mesmo Ollama (mais lentas do que em série).
- `python scripts/operacao/diagnostico_ram_vram.py` monitoriza RAM e VRAM **por processo**
  (via contadores do Windows, não pelo `nvidia-smi`, que em WDDM não os reporta) e
  deteta derrame e daemons duplicados.
