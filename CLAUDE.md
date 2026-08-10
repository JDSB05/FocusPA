# CLAUDE.md — Mapa do projeto Focuspa

> Contexto persistente para o Claude. Atualizar quando decisões importantes mudarem.
> Última revisão: 2026-07-29.

## O que é isto

Dissertação de mestrado: pipeline SOC de **dois estágios** para deteção e investigação
de anomalias em logs Windows Sysmon (dataset **LMD-2023**), com interface web Flask.
O utilizador (Jesus) escreve e quer respostas em **PT-PT**.

```
Elasticsearch → LogLLM (deteta) → Auditor (mede) → RCA gemma4:26b via MCP (investiga) → BD
```

- **1.º estágio — LogLLM**: BERT (8-bit) + Llama-3-8B (**4-bit NF4**) + LoRA. Janelas de
  128 logs por host; responde 'normal'/'anomalous'; ~1,5 s por ciclo de 10 janelas.
- **2.º estágio — RCA**: `gemma4:26b` no Ollama (**22,2 GB medidos**, ctx 32768, thinking ativo),
  loop agentico com ferramentas MCP (`es_log_search_tool`, `chroma_policy_search_tool`).
  Relatório forense JSON (attack_detected, causa-raiz `#n`→es_id, severidade, TTPs).
- **Auditor** (`audit_stats.py`): matriz de confusão dos 2 estágios vs labels, tempos
  por janela, estratificação EoRS/EoHT; resumo no Ctrl+C. Flight recorder por
  investigação em `logs/rca_debug/rca_YYYYMMDD.jsonl` (prompt + trace + veredicto + label).

## Ambiente (crítico)

- **Python**: conda env `focus-gpu` → `C:\Users\jesus\.conda\envs\focus-gpu\python.exe`
  (NÃO há `python` no PATH). Shell = PowerShell 5.1. Scripts de análise precisam de
  `sys.stdout.reconfigure(encoding="utf-8")` (consola cp1252).
- **GPU**: RTX 5090 32 GB partilhada: LogLLM 6,7 GB + gemma **22,2 GB medidos**
  (não 18 — o nominal dos pesos exclui KV cache/buffers). Folga real ~1,6 GB — acima disso o WDDM derrama para RAM partilhada e o RCA degrada em silêncio.
- **Serviços**: Docker (Elasticsearch :9200, PostgreSQL :5433, ChromaDB :8000),
  Ollama :11434, MCP server :9400, Flask :5000. Launcher: `setup/run.bat`.
- **Arranque**: `python mcp_server.py` → `python app/services/anomaly_service.py` (daemon,
  Ctrl+C imprime resumo) → `python -m flask run`.

## Mapa de ficheiros

| Ficheiro | Papel |
|---|---|
| `app/services/anomaly_service.py` | Daemon: ciclo de 5 min, deteção, fila RCA (1 worker), flight recorder |
| `app/services/soc_investigator.py` | Motor RCA: prompt SOC, compressão de janelas (#n→es_id), loop MCP, guard de pivots, pós-processamento |
| `app/services/audit_stats.py` | Auditor: métricas 2 estágios, tempos por janela, resumo |
| `app/services/elastic.py` | Janelas por host via search_after; **overlap parametrizável** (`LMD_WINDOW_OVERLAP`, default 0) |
| `app/LogLLM/model.py` | LogLLM (Llama 4-bit NF4 + BERT 8-bit + projector + LoRA) |
| `app/LogLLM/train.py` / `eval.py` | Treino LoRA / avaliação no test split (quality gate) |
| `app/windows_dataset/` | Adaptadores LoRA (`resultados_lmd_final/`) + `test_lmd_split.csv` (5160 janelas) |
| `mcp_server.py` | Ferramentas MCP (ES + Chroma); importa `reingest_lmd_index.py` (por isso este fica na raiz) |
| `app/services/daemon_manager.py` | Gestão do daemon (subprocesso) + edição segura do .env para a página /settings (2026-07-18); guard de instância única + deteção de órfãos (2026-07-24) |
| `app/routes/settings.py` + `controllers/settings_controller.py` + `templates/pages/settings.html` | Página Configurações: daemon on/off + parâmetros .env explicados (2026-07-18) |
| `app/LogLLM/train_loo.py` | Treino leave-one-host-out do LogLLM (protocolo justo vs RF) |
| `scripts/auditoria/analisar_metricas_llm.py` | Auditoria das métricas LLM (CSV + flight recorder + verificação tiktoken vs Ollama) |
| `scripts/operacao/criar_politicas_seguranca.py` | 6 políticas NL → Chroma+BD + teste de retrieval |
| `scripts/operacao/testar_rca_mitigacao.py` | Teste live do RCA: janela sintética → mitigação + quebra de política |
| `scripts/auditoria/analisar_rca_debug.py` | Diagnóstico do flight recorder |
| `scripts/auditoria/analisar_qualidade_rca.py` | Qualidade da fundamentação dos relatórios (sem labels; funciona em produção) |
| `scripts/auditoria/auditar_fp_rca.py` | Audita os FP do RCA contra evidência dura (janela + causa-raiz no ES + resultados dos pivots); imprime sempre o controlo negativo do método |
| `scripts/operacao/diagnostico_ram_vram.py` | Monitor de RAM/VRAM ao longo do tempo (Ctrl+C → resumo + veredicto); VRAM **por processo** via win32pdh, deteta derrame WDDM e daemons duplicados; CSV em `logs/recursos/` |
| `scripts/modelo/gerar_janelas_lmd.py` | Gera janelas treino/teste do LMD (por host, sem fuga de dados) |
| `app/.env` | Config ativa no topo + template comentado com TODAS as variáveis (sem BOM!) |
| `app/controllers/rag_controller.py` | Chat/RAG da web (modelo próprio `CHAT_LLM_MODEL`, independente do RCA) |

## Decisões validadas (não re-litigar sem dados novos)

1. **4-bit NF4 no Llama validado** (2026-07-11): F1 anomalia 96,33 % vs 96,29 % em fp16
   no test split completo; 6,7 GB vs 16,7 GB. Qualquer mudança de quantização exige
   re-correr `eval.py` como quality gate.
2. **O gemma4:26b NUNCA pivota por iniciativa própria** — 0 pesquisas espontâneas em
   >1000 investigações, mesmo com instrução obrigatória no prompt. O guard programático
   `SOC_MIN_PIVOTS=1` (ativo no .env) é indispensável; com pivot, confirmação de ataques
   reais ~100 %. O guard força *evidência*, não veredicto — o modelo mantém autonomia.
3. **Utilizador rejeitou guard condicional ao veredicto**: em produção não há labels;
   o processo deve ser idêntico com e sem verdade conhecida.
4. **Correlação dirigida por assinatura** (prompt): pesquisas host+tempo devolvem os
   primeiros 20 eventos cronológicos (ruído Splunk/DFSR) e enterram o sinal; o prompt
   manda filtrar por `process='mstsc.exe'`, `event_id='8'`, etc. Subiu EoHT de 27→86 %.
5. **Prompt SOC congelado** (2026-07-11, `SOC_L3_SYSTEM_PROMPT`): deteção 100 % por
   prompt engineering; não mexer sem pedido explícito. PT-PT obrigatório nos campos JSON.
6. **Labels do LMD não são fiáveis nos extremos**: hosts `attackrange.local` têm janelas
   100 % Label 1 que são só telemetria ambiente (Splunk UF/DFSR — sem sinal, nem na
   correlação ±60 min); e há ataques reais com Label 0 (mimikatz, exe→porta 4444,
   PSTools). **Estratificar sempre métricas por host e classe (EoRS/EoHT)**;
   "FPs do RCA" são maioritariamente ruído de rotulagem.
7. **Sampling do RCA**: nunca temperature 0.0 com thinking (loops/colapso); 0.7/0.95/64.
8. **1 worker RCA é deliberado**: ordem cronológica + duas gerações no mesmo Ollama são
   mais lentas do que em série.

## Números de referência (sessão de 6h45, 2026-07-24 — a da tese)

⚠️ **As métricas AGREGADAS em stream NÃO são reportáveis** (medido em 8 sessões): as
janelas benignas do LMD são finitas — FP fixa em 48–49 e VN em 55 a partir das ~3h —
enquanto os VP crescem sem limite. P = VP/(VP+49) tende para 100 % com a duração:
precisão 85,3 % (3h23) → 97,8 % (21h10), F1 89,1 % → 98,2 %, sem nada mudar. **Só o
eval estático (`eval.py`, partição fixa) mede qualidade de classificação.**

**Sessão de referência** (16:56–23:42, 81 ciclos, 821 janelas, 739 investigações):

- RCA: 26,1 s média | 25,5 mediana | p90 32,0 | 195 tok/s | 3,45 rondas | 1,61 pivots
- Deteção: 1,7 s/ciclo. Fila em equilíbrio (592 enfileiradas → 589 investigadas)
- **Host de referência WINDOWS10EVAL** (o único com janelas benignas — os attackrange
  são 100 % Label 1, logo o detetor não pode errar e o RCA não pode acertar):
  - LogLLM VP 293 / FP 49 / VN 55 / FN 21 → P 85,7 % | R 93,3 %
  - RCA VP 258 / FN 35 / VN 12 / FP 37 → P 87,5 % | R 88,1 %
  - **EoRS 69/71 = 97,2 %** (idêntico à sessão anterior e à de 9h09 — reproduz-se)
  - EoHT 189/222 = 85,1 % | Pipeline 258/314 = 82,2 %
  - **Precisão corrigida 99,7 %**: 36 dos 37 FP têm evidência dura (25 CreateRemoteThread,
    20 mstsc/RDP, 2 PSTools, 1 mimikatz) — ver `scripts/auditoria/auditar_fp_rca.py`
  - **Das 35 dispensas, 33 são janelas sem um único evento Label 1** → falhas reais = 2/293
- Controlo do método de auditoria: assinatura dura em 97,3 % dos FP e 69,3 % dos VP
  (RCA confirma) vs 0 % dos VN e 3,6 % dos FN (RCA dispensa) — a evidência acompanha o
  veredicto do RCA, não a label. É a prova mais forte da decisão 6.
- Qualidade (739 relatórios): ancoragem 96,7 % | coerência 86,6 % | correlação 98,8 % |
  PT-PT 100 % | score 88,0 %. TTPs: **99,7 % emitidos pelo modelo vs 88,4 % no relatório
  entregue** (11,3 % perdem-se no pós-processamento — bug de engenharia).
- Compressão real: mediana 71 %, média 54 %, 56 % das janelas ≥60 %.
- Eval estático (4-bit, 5160 janelas): 4044/47/32/1037 → especif. 98,9 %, F1 96,3 %


## Experiência LOO com pontuação contínua (2026-07-27, medido)

### O que é a AUC (explicação simples — não esquecer ao reportar)

Escolhe ao acaso UMA janela de ataque e UMA janela benigna. **A AUC é a
probabilidade de o modelo dar pontuação mais alta à de ataque.** 0,50 = moeda ao ar
(não distingue nada); 0,66 = acerta na ordem em 66 de cada 100 pares; 1,00 = acerta
sempre.

**Analogia do termómetro** (usar esta para explicar): o modelo mede "quão anómala"
é cada janela e há uma régua fixa — acima de zero diz "ataque". Duas avarias
diferentes produzem o mesmo sintoma "diz ataque a tudo":
- **termómetro avariado** (AUC ≈ 0,5): doentes e saudáveis dão valores misturados.
  Mover a régua não serve de nada.
- **régua mal posta** (AUC alta): os valores separam-se, só o corte está no sítio
  errado. Recalibrar resolve.

### Porque foi feita

O caminho generativo faz `argmax` sobre os logits (`model.py:363`) e **deita fora a
pontuação**. O resultado LOO (especificidade 0 %, sensibilidade 100 %) era compatível
com as duas avarias acima. `scripts/experiencias/auc_loo.py` reconstrói o prompt do `forward()` e
lê `logit(anomalous) − logit(normal)` em vez de aplicar `argmax`. **Não altera nada
do pipeline.**

### Os três valores (mesmas 165 janelas do WINDOWS10EVAL: 47 normais / 118 ataque)

| Modelo | Treino | AUC |
|---|---|---|
| `resultados_lmd_loo_WINDOWS10EVAL` | 20 274 janelas, COM attackrange | **0,4984** |
| `resultados_loo_semruido_WINDOWS10EVAL` | 17 342 janelas, SEM attackrange | **0,6617** |
| `resultados_lmd_final` (controlo, host visto) | tudo | **0,7779** |

O controlo é essencial: prova que o método de pontuação funciona (0,78 no modelo que
viu o host), pelo que o 0,4984 é do modelo e não do script.

### Leitura

1. **O colapso do LOO é de representação, não de limiar** — AUC 0,4984 = acaso. A
   hipótese de "só o limiar está mal" foi **refutada com medição**. Calibrar não salva.
2. **Prova causal do ruído de rotulagem**: remover 14 % do treino (2 932 janelas dos
   attackrange, 100 % Label 1 mas conteúdo = telemetria Splunk) sobe a AUC de 0,4984
   para 0,6617. **Menos dados, melhor generalização** — assinatura de atalho.
   Quantifica a decisão 6: o ruído vale ~0,16 de AUC em host novo.
3. **Não resolve**: o `argmax` continua a dizer "anomalous" às 165 janelas
   (especificidade 0 % no ponto de operação real). Recuperou-se ~58 % do caminho
   até ao controlo.
4. **A causa restante é ESTRUTURAL, não de rótulos**. Composição do treino:
   `LAPTOP-ROPR18AK` 16 398 janelas / 0,006 % anómalas; `win-dc-128.attackrange`
   2 428 / 100 %; `WIN-J23NIGGP1Q6` 944 / 98,9 %; `WINDOWS10EVAL` 662 / 77,2 %.
   **Cada host é quase todo de uma só classe** → "que máquina é esta" prevê "é
   anómalo". Tirar os attackrange reduz o confundimento de 3 hosts para 1, não o
   elimina. O único host com mistura real é o que se retira no LOO.
   → Reforça a `sec:res-adocao` da tese: um conjunto de treino precisa das duas
   classes DENTRO de cada host, que é o que a auto-rotulagem pelo investigador
   sobre telemetria passiva produziria.

### Ficheiros (isolados — nada do pipeline foi tocado)

- `scripts/experiencias/auc_loo.py` — mede a AUC de qualquer checkpoint; `--modelo <pasta>`.
  Imprime também a calibração possível por percentil dos normais (não precisa de
  rótulos de ataque).
- `scripts/experiencias/train_loo_semruido.py` — treino LOO sem os attackrange; importa o
  `train.py` sem o alterar; grava em pasta com nome próprio.
- ⚠️ **Armadilha**: as 4 fases de treino são `set_train_only_Llama` →
  `set_train_only_projector` → **`set_train_projectorAndBert`** → `set_finetuning_all`.
  Inventei `set_train_projectorAndLlama` e o treino rebentou 30 min depois, na fase
  2.2. Validar nomes de métodos contra o `model.py` ANTES de lançar treinos longos.

## Baseline Random Forest vs LogLLM (2026-07-15, medido)

`app/LogLLM/Random_Forest_Comparação.py` = baseline RF + TF-IDF (5000 features). O protocolo original
(80/20 aleatório do CSV de **treino**) não é comparável ao `eval.py`; foi re-corrida em
protocolo justo: treino = `LMD_JANELAS_HOST_TRAIN.csv` (20936 janelas, com o mesmo ruído
SOC do `train.py`), teste = `test_lmd_split.csv` (5160, o mesmo do LogLLM; 0 janelas em
comum, mas os 6 hosts do teste também existem no treino).

| No mesmo test split | VN/FP/FN/VP | Precisão | Recall | F1 anomalia |
|---|---|---|---|---|
| LogLLM 4-bit (`eval.py`) | 4044/47/32/1037 | 95,7 % | 97,0 % | 96,3 % |
| RF+TF-IDF (protocolo justo) | 4078/13/1/1068 | 98,8 % | 99,9 % | 99,4 % |
| RF protocolo original (`Random_Forest_Comparação.py`) | — | 99,2 % | 99,8 % | 99,5 % |

**A RF ganha in-distribution, mas por memorização lexical, não por deteção:**

- Top features Gini: `appdata`, `lsass`, `splunk`, `splunkuniversalforwarder`,
  `wineventlog`, `admon` — assinaturas de *ambiente/telemetria*, não de ataque.
  Reproduz na perfeição o ruído de rotulagem (`win-dc-128`: 606/606 "certos" em janelas
  que a decisão 6 mostra serem só telemetria com Label 1).
- **Leave-one-host-out** (host removido do treino) — a RF colapsa em hosts novos:
  - `WINDOWS10EVAL.stefania.local`: F1 84,8 % | FP 30/47 normais (especificidade 36 %)
  - `WIN-J23NIGGP1Q6.sysmon_set.local`: F1 63,2 % | recall 47,0 %
  - `win-dc-128.attackrange.local`: 100 % — mas porque os hosts irmãos attackrange
    continuam no treino com a mesma assinatura Splunk/DFSR (ruído de labels, não sinal).
- Prevalência realista (1–3 anomalias/ciclo, não os ~91 % do replay LMD): a ~2 % de
  prevalência, FPR 1,15 % do LogLLM → precisão ~63 %; RF in-distribution → ~87 %; mas a
  RF no host novo (FPR 64 %) → precisão ~3 %, inutilizável. Em produção, todo o host é
  "novo" — o cenário LOO é o cenário de deployment.
- **Vantagens RF**: treina em segundos em CPU, sem GPU, features interpretáveis; é a
  baseline honesta para a dissertação. **Vantagens LogLLM**: representação semântica
  (BERT) em vez de contagem de tokens, degrada de forma graciosa em vez de colapsar em
  vocabulário novo, e é o único dos dois consistente entre eval offline (F1 96,3 %) e
  daemon em streaming (F1 96,5 %).
- **Em falta para fechar o argumento**: o LOO equivalente do LogLLM exige re-treinar a
  LoRA sem o host (caro; não foi feito). O colapso da RF está provado; a superioridade
  de generalização do LogLLM está fundamentada mas não medida diretamente.
- Scripts do diagnóstico: scratchpad da sessão de 2026-07-15 (`rf_fair_eval.py`,
  `rf_diagnostico.py`) — recriáveis a partir desta secção se necessários.

## Armadilhas conhecidas

- `Test-Path`/`Remove-Item` com nomes com `[...]` (CSVs do LMD) exigem `-LiteralPath`.
- PowerShell 5.1 `Out-File/Set-Content -Encoding utf8` escreve BOM — o dotenv lê o BOM
  como chave fantasma; usar `[IO.File]::WriteAllText` com UTF8 sem BOM.
- O validador de PPTX e scripts com unicode precisam de `PYTHONUTF8=1` ou reconfigure.
- Sessões do daemon atravessam a meia-noite → flight recorder fica em 2 JSONL.
- Em testes curtos: `RCA_DRAIN_ON_EXIT=1` antes do Ctrl+C, senão o recall global do
  resumo sai penalizado pelas investigações descartadas na fila.
- **NUNCA correr dois daemons em simultâneo** (medido 2026-07-23/24): cada um carrega o
  LogLLM (~6,4 GB de VRAM). A gemma a ctx 32768 não ocupa 18 GB mas **22,4 GB** reais
  (16,2 dedicada + KV cache/buffers). Dois daemons → 38,4 GB pedidos em 32,6 GB → o WDDM
  demove 6,25 GB dos pesos da gemma para RAM partilhada. **O `/api/ps` do Ollama MENTE**
  (reporta a alocação pedida, diz "derrame ~0 %"). Sinal fiável:
  `(Get-Counter '\GPU Process Memory(*)\Shared Usage')` — se o `llama-server` tiver >0,
  o RCA já está degradado. Custo medido: geração 186,7 → **0,9 tok/s** (207×), prefill
  31 183 → 345 tok/s, investigação 26,3 s → **89 min** (mediana), deteção 1,5 → 43,4 s/ciclo.
  Zero erros no log — falha totalmente silenciosa. Em 17 h: 10 investigações concluídas,
  1 744 descartadas. `RCA_DRAIN_ON_EXIT` não salva (drenar a fila levaria ~107 dias).
- `tiktoken` estava em falta no env até 2026-07-13 (instalado); `lxml` é dependência
  do `python-docx` (não remover).
- Não editar PPTX com PowerPoint COM aberto ao mesmo tempo que o unpacked/zip.

## Estado / histórico recente

**Julho 07–18** — auditoria do RCA via flight recorder; 4-bit validado; correlação
dirigida + PT-PT no prompt; prompt congelado; limpeza do projeto (17 ficheiros, 1,6 GB);
overlap de janelas em `elastic.py` (default 0); baseline RF em protocolo justo + LOO.

**2026-07-23/24 — incidente de 4 daemons acumulados** (ver Armadilhas). Causa: o
`_GestorDaemon` guardava o estado só em memória; um Ctrl+C no Flask perdia a referência
mas o subprocesso sobrevivia (`CREATE_NEW_PROCESS_GROUP`) e a página deixava arrancar
outro. **Guard de instância única implementado**: estado em `logs/daemon/daemon_state.json`;
`detetar_daemons()` varre o SO por `anomaly_service.py` (psutil) e apanha órfãos, lendo
`FOCUSPA_DAEMON_STOPFILE` do *environ* do processo alvo para os parar graciosamente;
`iniciar()` recusa com 409 + lista; `parar_pid()` recusa PIDs que não sejam daemons e
pid<=0 (CTRL_BREAK com 0 atingiria o Flask). UI: painel de aviso em /settings + diálogo
de conflito. Validado com os 4 órfãos reais (paragem em ~12 s cada, VRAM 1 542 → 31 320 MB).

**2026-07-24 — auditor e scripts corrigidos** (4 correções, todas com o mesmo padrão:
o denominador/âmbito da métrica estava errado, não o modelo):
1. **Bloco [4] por host** em `audit_stats.py` + `registar_deteccao_janela` (aditivo):
   o EoRS agregado de 38 % escondia WINDOWS10EVAL 97,2 % e attackrange 20–23 %.
2. **FN sem Label 1 explicitados** no resumo.
3. **TTPs**: denominador passou a ser os relatórios que CONFIRMAM ataque.
4. **Checklist de sinais duros**: as regexes casavam no TEXTO DAS INSTRUÇÕES do prompt.
   `wevtutil` aparecia em 589/589 prompts mas só em 75 blocos de eventos; `mimikatz` em
   589/589 (está no rodapé). O bloco de eventos passou a ser delimitado dos **dois lados**
   (`[#1]` → `

` após o último `[#n]`). ⚠️ **Qualquer análise futura que procure
   padrões no prompt TEM de usar esta delimitação.**

**2026-07-25 — atributos Sysmon enviados ao RCA** (auditoria de 6000 eventos; atenção:
o vazio na ingestão do CSV é a string `"0"`, não `""`). Dos 95 campos, o prompt enviava
17. Lacuna grave: **`ImageLoaded` (100 % dos EventID 7) não era enviado** — o prompt dizia
QUEM carregou mas não O QUÊ, tornando DLL side-loading (T1574.002) indetetável.
Acrescentados `ImageLoaded`, `IntegrityLevel` (só High/System), `OriginalFileName` (só se
difere), `CallTrace` (160 ch., marca UNKNOWN) e `QueryResults`. **`ImageLoaded` NÃO pode
entrar na `_assinatura_semantica`**: cada DLL virava um grupo e em janelas dominadas por
carregamentos (11 % do corpus) os grupos triplicavam (31→91). Solução: a assinatura ignora
a DLL e o grupo **acumula as DLLs distintas** (`grupo["dlls"]`, limite 6 + "(+N)");
40 eventos/39 DLLs → 3 grupos. `OriginalFileName` teve de ser condicionado a
`not ImageLoaded` (nos EventID 7 esse campo **é** o nome da DLL). Custo: **+13,6 %
(~330 tokens/janela)**, compressão inalterada. `Hashes` DE FORA (sem base de IoC).
⚠️ **Falta o A/B de qualidade** — replay das mesmas janelas para confirmar que o
EoRS 69/71 não regride.

**Pendentes**: `Dockerfile` e `LMD/LMD_PROPRIO_LOGLLM_FINAL.csv` (176 MB) apagáveis mas
sem decisão; `tests/` vazia. Próximos passos: A/B dos atributos novos; eventual
`LMD_WINDOW_OVERLAP=25%` (sessões com overlap diferente não são comparáveis).


## tarefas-18/07/2026 — FECHADO

Sete tarefas concluídas e validadas: MCP autostart (`start_mcp_server_if_needed`),
página /settings, campo `mitigation` no relatório RCA (99,7 % dos confirmados; prompt
congelado NÃO foi tocado), LOO do LogLLM (secção própria), correção das métricas LLM
(secção própria), 6 políticas NL no Chroma (`scripts/operacao/criar_politicas_seguranca.py`,
top-1 em 5/6 cenários). Armadilha retida: **CTRL_BREAK não chega a processos sem
consola** → mecanismo duplo de paragem (ficheiro-sentinela + CTRL_BREAK), timeout
120 s (600 s com `RCA_DRAIN_ON_EXIT=1`).


## LOO do LogLLM (2026-07-18, medido) — atualiza a secção da baseline RF

Treino sem `WINDOWS10EVAL.stefania.local` (662 janelas removidas), avaliação nas
165 janelas de teste desse host (47 normais / 118 ataque), mesmo caminho generativo
do eval.py. Sanidade do harness confirmada: o modelo de PRODUÇÃO (host visto) nas
mesmas 165 janelas dá previsões mistas.

| Nas 165 janelas do WINDOWS10EVAL | VN/FP/FN/VP | Especif. | Recall | F1 anomalia |
|---|---|---|---|---|
| LogLLM produção (host NO treino) | 24/23/6/112 | 51,1 % | 94,9 % | 88,5 % |
| **LogLLM LOO (host fora do treino)** | **0/47/0/118** | **0 %** | **100 %** | 83,4 % |
| RF LOO (host fora do treino) | 17/30/9/109 | 36,2 % | 92,4 % | 84,8 % |
| RF in-dist (host no treino) | 36/11/1/117 | 76,6 % | 99,2 % | 95,1 % |

**Leitura honesta (substitui o "degrada de forma graciosa" da secção RF, que o LOO
NÃO confirma ao nível do detetor):**

1. **Ambos colapsam no host novo, com modos de falha diferentes**: o LogLLM LOO
   colapsa para "tudo anómalo" (especificidade 0 %, recall 100 %); a RF LOO perde
   ataques (9 FN, recall 92,4 %) além de 30 FP. Nota: até in-distribution este host é
   difícil (23 dos 47 FP totais do eval.py concentram-se aqui).
2. **O modo de falha do LogLLM é "fail-safe" no pipeline de 2 estágios**: 47 FP custam
   ~20 min de RCA e são filtráveis pelo 2.º estágio (filtragem de FPs medida: 22,45 %);
   os 9 FN da RF são irrecuperáveis — nenhum estágio a jusante os vê. Num SOC, perder
   ataques é pior do que investigar a mais.
3. **Causa provável comum: ruído de rotulagem do treino** (decisão 6) — os hosts
   attackrange ensinam "telemetria de aspeto normal = anomalous", o que no host novo
   se traduz em prever anomalous para tudo (LogLLM) ou decorar assinaturas de ambiente
   (RF). O LOO com labels limpos é experiência futura.
4. **Argumento da dissertação revisto**: a superioridade do LogLLM em host novo NÃO é
   especificidade do detetor isolado (medida: 0 % vs 36 % da RF); é recall preservado
   (100 % vs 92,4 %) + arquitetura de 2 estágios que absorve os FP. A Discussão e a
   Conclusão da tese foram corrigidas em conformidade (2026-07-18).
5. **"Precisar de treino" não distingue os dois modelos**: ambos são supervisionados
   e exigem os mesmos rótulos normal+anómalo; a sensibilidade a rótulos errados é
   propriedade do paradigma supervisionado (Le & Zhang, ICSE 2022 — pequenas frações
   de labels errados degradam rapidamente; supervisionados são os mais sensíveis).
   Alternativas sem rótulos: semi-supervisionado (só normais) é menos sensível mas
   menos exato; zero-shot (LogPrompt, ICPC 2024) dispensa treino mas F1 absoluto
   muito abaixo do afinado — a 1.ª iteração do projeto (15,6 % precisão) é a medida
   local disso. Argumento completo + 3 refs verificadas na tese (sec:res-rf,
   tarefa D no CLAUDE.md da tese).

## Métricas dos LLM (auditoria 2026-07-18, medido)

- **O método antigo estava errado**: tokens estimados com tiktoken `cl100k_base`
  (encoding da OpenAI — subestimou o prompt em 45,6 % no teste com qwen2.5:1.5b) e
  tokens/s = tokens_estimados/wall-time (incluía load do modelo e rede). Verificação
  live: método antigo 44,2 tok/s vs real 351,0 tok/s (~8× de erro; wall 6,02 s dos
  quais 5,16 s eram load). Corrigido: contadores do Ollama (`eval_count`/`eval_duration`),
  coluna `token_source` distingue linhas novas (`ollama`) das antigas
  (`tiktoken-estimate`). O loop RCA agentico não registava métricas nenhumas — agora
  grava por ronda no flight recorder (`ronda_meta`).
- Histórico `metrics/llm_metrics.csv` (TODO estimado, comparável só entre si):
  gemma4:12b RCA 741 chamadas, mediana 34,3 s; gemma4:26b (só fallback ask_llm)
  33 chamadas, mediana 18,6 s; deepseek-r1:8b 123 ch., mediana 18,6 s;
  gemma4:31b inviável (mediana 893 s). 2221 linhas deepseek-r1 são 100 % erros
  (lixo, tokens/s ~4358 é artefacto de resposta de erro instantânea).
- Flight recorder (3422 investigações): média 29,7 s, mediana 28,1 s, p90 42,2 s
  por investigação; 6773 rondas, 77 % com thinking visível.
- **gemma4:26b — números de referência REAIS (medidos 2026-07-18)**: verificação
  isolada 202,6 tok/s; em produção (sessão 3h23m, 1059 rondas com contadores):
  **média 186,7 tok/s | mediana 186,4 | min 137 | máx 196**; ~1267 tokens gerados
  por ronda (inclui thinking). A estimativa tiktoken antiga perdia os tokens de
  thinking (contava 257 quando o real era 1054, −75,6 %).
- Sessão de validação 18/07 (3h23m, 410 janelas, 337 inv., replay WINDOWS10EVAL):
  RCA P 87,9 % | R 89,5 % | EoRS 68/70 (97,1 %) | EoHT 187/215 (87,0 %) |
  filtragem FPs 28,6 % — consistente com as referências; a mitigação no prompt
  não degradou a deteção.
- ℹ️ `CHAT_LLM_MODEL` pode ser configurado dinamicamente na página `/settings` para qualquer modelo instalado no Ollama (ex: `deepseek-r1`, `deepseek-coder-v2`, `gemma4:26b`).

## tarefas-22/07/2026 (frontend + FP) — FECHADO

Trabalho de interface concluído e validado (detalhe no código e no git). Retêm-se
apenas os factos não óbvios:

- **Falsos positivos end-to-end**: `Anomaly` tem `false_positive`/`false_positive_at`/
  `fp_source` ('rca'|'analyst') + `status_label`; migração idempotente no
  `app/__init__.py`. **O daemon marca FP automaticamente quando `attack_detected`
  é False** — é isto que alimenta a métrica de filtragem do 2.º estágio.
- **Armadilha dos `.0`**: a exportação original do CSV converteu inteiros para float
  (`EventID: "13.0"`). Higienizado em 3 pontos: `clean_log_dict` (elastic.py),
  `cleanFloatNumbers` (layout.html) e `_clean_val` (reingest_lmd_index.py).
- **Logs do daemon**: `TimestampedStream` prefixa `[YYYY-MM-DD HH:MM:SS]` a cada
  linha; ficam em `logs/daemon/`.
- `asgiref>=3.7.0` é dependência real (rotas async do Flask + MCP).
- BD de demonstração: 6040 anomalias, 1449 FP (24,0 %), 350 registos de auditoria.


## Reprodutibilidade do treino do LogLLM (2026-07-29, medido)

O eval estático foi re-corrido nos adaptadores de produção e o treino foi repetido de raiz
para uma pasta nova, com o mesmo `train.py`, o mesmo `LMD_JANELAS_HOST_TRAIN.csv`
(20 936 janelas: 16 558 normais / 4 378 ataque, sampler a 23 653 amostras/época) e a
**mesma partição de teste**. Treino: **33,9 min**.

| Ponto de controlo | VN/FP/FN/VP | Precisão | Recall | F1 anomalia |
|---|---|---|---|---|
| `resultados_lmd_final` (produção) | 4044/47/32/1037 | 95,66 % | 97,01 % | **96,33 %** |
| `resultados_lmd_verificacao` (re-treino) | 4040/51/30/1039 | 95,32 % | 97,19 % | **96,25 %** |

**Diferença: 12 janelas em 5 160 (0,12 %), F1 −0,08 p.p.** O número da tese é uma
propriedade do método e dos dados, não daquele ponto de controlo. A pequena variação
apesar da `seed=42` vem do não-determinismo dos kernels CUDA no backward.

⚠️ **NUNCA correr `python app/LogLLM/train.py` diretamente**: o bloco `__main__` reescreve
`resultados_lmd_final` **e** `test_lmd_split.csv` — os adaptadores E a partição de teste de
toda a dissertação. Usar `scripts/modelo/retreinar_logllm_verificacao.py` (replica o
pré-processamento importando o `train.py`, escreve noutra pasta, recusa
`resultados_lmd_final` como destino) e `scripts/modelo/avaliar_checkpoint.py --modelo <pasta>`
(corre o `eval.py` contra qualquer ponto de controlo sem o editar).

⚠️ `eval.py` rebenta com `UnicodeEncodeError` na consola cp1252 (emoji num `print`):
correr com `PYTHONUTF8=1 PYTHONIOENCODING=utf-8`.

## Vias já investigadas e descartadas (2026-07-28) — não re-litigar

Revisão de literatura feita e verificada; o documento longo foi apagado, ficam as
conclusões acionáveis:

- **Adaptação de domínio adversarial (DANN/GRL) e IRM: não fazer.** Zhao et al.
  (ICML 2019) provam um limite inferior para o erro conjunto de qualquer método de
  representação invariante quando as marginais de rótulo divergem entre domínios — que
  é exatamente este caso (um anfitrião com 0,006 % anómalas, outro com 100 %).
  Gulrajani & Lopez-Paz (ICLR 2021): com seleção de modelo honesta, nenhum algoritmo de
  generalização de domínio supera o ERM em mais de um ponto.
- **Métodos cross-system de logs (LogTAD, MetaLog, LogAction, ZeroLog): domínio errado.**
  São avaliados entre *sistemas* diferentes (BGL↔Thunderbird), onde o vocabulário é
  disjunto mas a semântica de falha é partilhada. Aqui é o mesmo Sysmon em máquinas
  diferentes: o esquema é idêntico e o que difere é o perfil de utilização. Metade
  exige rótulos no ambiente de destino.
- **Grafos de proveniência completos: não cabem.** Bilot et al. (USENIX Sec 2025)
  reimplementaram 8 sistemas do estado da arte e concluem que não são viáveis para
  deployment; nenhum é avaliado entre anfitriões; e não cabem na folga de VRAM.
- **O dataset que resolveria o problema estrutural existe**: DARPA OpTC corrigido e
  rotulado, **DOI 10.57745/UXCWOC** (875 GB, CC-BY 4.0, publicado 2026-01-28;
  `correctedoptc.inria.fr`). ~500 anfitriões Windows 10, com dias benignos e dias de
  ataque **nas mesmas máquinas** — a propriedade que falta ao LMD. É o passo que
  transformaria "medi num anfitrião" em "generaliza". Alternativa reproduzível se o
  volume for proibitivo: **SOCBED** (`fkie-cad/socbed`), que gera o ambiente em VMs.

## Piso trivial e ablação do atalho (2026-07-28, medido) — REGRA DE MÉTODO

**A razão de compressão gzip de uma janela (bits comprimidos / caráter, sem treino, sem
vocabulário, sem GPU) separa ataque de benigno com AUC 0,761–0,950 em TODOS os anfitriões
e partições com as duas classes.** (O nº de caracteres também mantém direção consistente,
mas mais fraco: 0,589–0,902. As restantes estatísticas invertem entre anfitriões.) É mais do que qualquer modelo do projeto no anfitrião
retido: LogLLM LOO 0,4984 | LOO sem ruído 0,6617 | produção 0,7779 | MLM invertido 0,8100
| uma classe TF-IDF+IForest 0,9171 ± 0,010 | char 3-5 + IForest 0,9361 ± 0,005 | **gzip
0,9499**.

→ **Nenhuma AUC é reportável sem os controlos triviais ao lado, nas mesmas janelas.**
Script: `scripts/experiencias/controlo_trivial.py`. É o mesmo princípio do controlo negativo do
`auditar_fp_rca.py`.

**Ablação da canonicalização** (`scripts/canonicalizacao.py` + `ablacao_canonicalizacao.py`,
3 amostras de ajuste):

| nível | prever anfitrião | vocab. novo | AUC transferida | AUC próprio |
|---|---|---|---|---|
| N0 cru | 98,1 % | 92,2 % | 0,9207 ± 0,005 | 0,5599 |
| N1 identificadores voláteis | 98,0 % | 87,6 % | 0,9345 ± 0,004 | 0,6147 |
| N2 + interior dos caminhos | 98,6 % | 86,6 % | 0,8508 ± 0,007 | 0,6580 |

1. **O atalho NÃO está nos identificadores voláteis.** Termos que continuam a identificar
   a máquina após N2: `system, windows, sysmon_operational, program, files, exe, splunk,
   eventid, image, microsoft, winevtlog`. O atalho é o **inventário de software** — e o
   nome de um executável é inventário (`splunk-winevtlog.exe`) E comportamento
   (`mimikatz.exe`) ao mesmo tempo. Remover um remove o outro.
2. O sinal transferido sobrevive ao N1 (Δ dentro do ruído) e cai 7 p.p. no N2: parte está
   na árvore de diretórios, que é inventário e comportamento (`\AppData\Local\Temp\`).
3. No cenário **próprio anfitrião** a canonicalização ajuda monotonamente — transferir e
   aprender localmente são problemas diferentes.
4. ⚠️ **Armadilha**: a 1.ª versão usava UMA amostra de ajuste e concluiu o contrário
   (0,9255→0,9006). Nenhuma comparação de AUC vale sem várias amostras.

**Uma classe consolidada** (`scripts/experiencias/umaclasse_consolidado.py`): a escolha do DETETOR pesa
mais que a representação (mesma rep.: IForest 0,9171 vs OC-SVM 0,4518). Char n-gramas > TF-IDF
palavra. Calibração sem rótulos por percentil de um período limpo reservado — **nunca pelo
percentil do conjunto avaliado** (com 71,5 % de ataque dá especif. 100 %/sensib. 28 %,
artefacto). P@2 % realista 18–25 % com filtragem do 2.º estágio.

**MLM (resultado 6) corrigido** (`exp_mlm/mlm_score_corrigido.py`): a complexidade do input
NÃO é o confundidor previsto por Serrà et al. (ICLR 2020) — **é ela o sinal**. Resíduo de
regressão dá AUC efetiva 0,7991, abaixo do gzip sozinho (0,9499). O BERT não acrescenta
nada acima de um compressor universal.

## Migração para empresa nova (2026-07-29) — `migracao/`

**Um comando faz tudo**, da pasta de logs ao detetor avaliado:

    python migracao/migrar_tudo.py --logs <pasta> --empresa acme
    python migracao/migrar_tudo.py --logs <pasta> --empresa acme --so-gates   # 30 s, sem GPU

O orquestrador encadeia: ingestão → perfil → detetores → gates → fila → indexação no ES
da empresa → arranque de um MCP dedicado → rotulagem pelo RCA → corpus → treino →
avaliação. É **retomável** (estado em `<saida>/estado.json`) e escreve o relatório de
decisões em `<saida>/relatorios/migracao.md`.

**Os gates decidem, não só falham.** Quatro severidades: `ok`, `aviso` (prossegue, afeta
a interpretação), `corrig` (remediação automática registada) e `PARA`. Bloqueios:
cobertura dos detetores, orçamento de GPU (fila ÷ 110 inv./h antes de a gastar),
dimensão do corpus (<8 positivos ou <30 negativos) e — o central — **duas classes dentro
da mesma máquina**, sem o qual o modelo aprende a distinguir máquinas e o resultado
parece bom (foi o que deu AUC 0,9021 agregada com 0,33/0,57 por anfitrião). `--forcar`
ignora bloqueios e fica registado no relatório.

**A pasta é autossuficiente** desde 2026-07-29: `canonicalizacao.py` mudou-se para cá e
as 22 assinaturas ATT&CK estão em `migracao/assinaturas.py` (as 10 primeiras têm de ficar
sincronizadas com `scripts/auditoria/auditar_fp_rca.py` — é a mesma definição de evidência que
sustenta a tabela de controlo da tese). Única dependência que fica em `scripts/`:
`migracao/avaliar.py` carrega a função de pontuação do `auc_loo.py`, para não haver duas
implementações do mesmo cálculo.

## Processo de migração — CONFIGURAÇÃO DE MELHORES RESULTADOS (consolidado 2026-08-03)

Descrição canónica do processo validado; as secções datadas abaixo são a evidência.
Redação em prosa para a tese em `analises/processo_migracao.md`.

**O pipeline que dá os melhores resultados, por ordem:**
1. **Recolha passiva → janelas** 128 eventos/host, cronológico, serialização de produção
   (paridade obrigatória). **Limite de 150 char/evento** (`LIMITE_EVENTO`/`OPTC_MAX_TEXTO`):
   deriva-se por regra (menor limite que preserva ≥95 % do texto benigno, medido só em
   benignas) e mata o artefacto de comprimento (ScriptBlock do Empire: 585–1115 → ~80 ch).
2. **Auto-rotulagem pelo RCA** sob o filtro de evidência dura (assinatura ATT&CK no bloco
   de eventos OU pivot com causa-raiz real). Concordância com a verdade **99,4 % treino /
   97,0 % teste**. Fila: amostrar os DOIS extremos + estrato `A_assinatura` (o sinal pode
   estar invertido — beaconing comprime melhor).
3. **Gates** que decidem; o central é **duas classes dentro da mesma máquina** (sem ele
   AUC agregada 0,90 com 0,33/0,57 por host — atalho de identidade).
4. **Treino a partir dos adaptadores do LMD (warm-start)** — ver secção do-zero vs on-top.
5. **Avaliação**: piso = MÁX sobre triviais, emparelhamento por comprimento, AUC DENTRO de
   cada máquina, LOO. Nunca a AUC agregada nem o gzip sozinho.
6. **Inferência = modelo + flag de assinatura** (1.º estágio). Ver secção da flag.

### Treino do zero vs warm-start do LMD (2026-08-03, medido, 3 sementes)
`scripts/experiencias/sweep_zero_vs_ontop.py` + `treinar_lora.py --seed` (opção nova,
opcional; sem ela mantém-se o 42). Universo operacional completo (22 169 janelas fora do
treino, 1169 ataques). **do-zero média 0,787 | warm-start 0,828 | piso nchar 0,759.**
Diferença +0,041, **bootstrap IC95 % [+0,028, +0,053], P(>0)=100 %**, sementes sem
sobreposição. Emparelhado por comprimento 0,776 vs 0,859 (piso 0,55). **Correção da
decisão:** o "de raiz = 0,4554 acaso" era artefacto de corpus pequeno (180 janelas); com
3274 o de-raiz já não colapsa mas fica À TANGENTE do piso; o warm-start é o que o tira do
trivial. Detalhe: `analises/do_zero_vs_ontop_optc.md`. Checkpoints em pastas próprias
(`resultados_optc_cap150_{zero,lmd}_s{1,2,3}`) — nada do original tocado.

### Recall: flag de assinatura na inferência recupera os ataques DILUÍDOS (2026-08-02, medido)
O recall de 52 % do detetor NÃO é, na maior parte, teto de representação — é **diluição**:
os ataques perdidos têm o IoC (ex.: `powershell`/`IEX`) em 1-2 eventos entre 128 e o
pooling lava-o. `scripts/experiencias/flag_assinatura_inferencia.py` (assinaturas sobre
os eventos crus via `texto_dos_eventos`, NÃO o Content — armadilha) mede: assinatura
sozinha no universo completo **recall 85,1 % a 0,81 % FP**; **modelo OU assinatura leva o
recall de 52 % → 92 % com especificidade 99,9 % → 99,4 %**. Recomendação: correr a
verificação de assinatura como flag do 1.º estágio na inferência, não só na rotulagem.
Ressalva: específico do tooling (domina `IEX/download`); os ~15 % sem IoC são o teto real.
**Vias rejeitadas por medição**: rehearsal (base LMD não separa os ataques OpTC, AUC 0,58
nas janelas perdidas = acaso) e novidade genérica por host (0,64 com baseline reservada —
o resultado 0,91 era fuga da baseline do próprio conjunto). Detalhe:
`analises/recall_novidade_host.md`.

## Protótipo de migração — detalhe das fases

Um comando: `python migracao/migrar.py --logs <pasta> --saida <pasta>`. Lê CSV/JSON/JSONL
recursivamente, deteta as colunas sozinho (`Computer`/`host.name`/`winlog.computer_name`),
janela 128 eventos por host **importando** o `gerar_janelas_lmd.py` e o `soc_investigator.py`
(verificação de paridade obrigatória), ajusta um detetor de uma classe por máquina, corre
4 gates e produz a fila de investigação. ~30 s para 180 k eventos, CPU.

Fases 5–8 (GPU exclusiva): `indexar.py` (índice ES **da empresa**, nunca o do LMD) →
`rotular_rca.py` (RCA como professor) → `corpus.py` → `treinar_lora.py` → `avaliar.py`.
`mcp_server.py` passou a ler `MCP_PORT` do ambiente (default 9400) para haver um MCP por
empresa. Detalhe completo: `analises/resultado_ciclo_migracao.md` e `migracao/README.md`.

### Os cinco factos medidos que interessam

1. **Rotulagem automática pelo RCA: 99,3 % de concordância com a verdade** (42,4 % → 48,8 %
   → 99,3 % à medida que se acrescentam controlos, as três recalculadas no MESMO
   instantâneo E só com as investigações da versão final do filtro).
   ⚠️ O ficheiro da fictícia mistura 3 versões: dos 422 registos, 96 são erros, 71 estão
   corrompidos, 60 são de versão intermédia, **147 são finais**. Válidas: 147 + 36 + 210
   = **393**. Filtrar sempre por `pivots`/`rotulo_fraco` preenchidos e `rotulo != erro`. Sem intervenção humana. O corpus que treinou o modelo avaliado é o da
   empresa realista e tem 98,3 % (treino) / 88,1 % (teste) — não os 99,5 %.
   Armadilha adicional: o processo continuou a correr DEPOIS de o corpus ter sido
   construído; o `corpus.json` guarda o que foi efetivamente usado.
2. **A verificação da linha de base é a operação de que tudo depende** (estrato D: o RCA
   investiga 12 janelas da própria linha de base). Critério fixado com 4 casos medidos:
   **taxa de CONFIRMAÇÃO com evidência dura > 10 % reprova**. A taxa de "não dispensa"
   parecia melhor mas reprova uma linha de base genuinamente limpa (o `incerto` mede
   hesitação do modelo, não compromisso da máquina).
3. **O atalho reproduz-se dentro do próprio ciclo**: 1.º ensaio deu AUC global 0,9021 e
   por anfitrião 0,33/0,57. Os normais vinham de uma máquina e os ataques das outras.
   → **critério de adoção = AUC DENTRO de cada anfitrião**, nunca a agregada. Prova mais
   limpa: o modelo treinado de raiz dá 0,8044 agregado e 0,4554 dentro da máquina.
   O conjunto de avaliação tem 1 095 janelas do LAPTOP TODAS benignas + 542 do
   WINDOWS10EVAL (110b/432a) — é essa composição que infla o agregado.
4. **Partir dos adaptadores do LMD é essencial**: com 180 janelas de corpus, a partir do
   LMD dá AUC 0,8093 / recall 95,4 %; **de raiz dá 0,4554 / recall 28,2 %** (acaso).
5. **Não adotar ainda**: 0,8093 bate o detetor de uma classe na mesma máquina (0,5167)
   mas não o piso gzip (0,9381). Faltam
   positivos (13 janelas de ataque no treino), negativos operacionais da mesma máquina
   (estrato C: 300 na fila, 0 corridos) e mais máquinas com as duas classes. ~1 h de GPU.

⚠️ **Duas fugas assumidas no desenho, a declarar sempre que estes números forem usados**:
(a) o período limpo da "empresa realista" foi localizado **com os rótulos verdadeiros**
(maior corrida contígua sem evento de ataque) — mede-se o processo com a premissa
satisfeita, não a capacidade de a garantir; (b) as janelas têm 50 % de sobreposição, pelo
que as de avaliação junto à fronteira temporal partilham metade dos eventos com as de
treino. Nenhuma altera a ordenação dos sistemas.

### Filtro de evidência (o que impede rótulos maus)

Ataque só com **assinatura dura ATT&CK** no bloco de eventos (22 assinaturas: 10 do
`auditar_fp_rca.py` + 12 genéricas). Normal só se o modelo **tiver pivotado**. Resto =
`incerto`, fora do treino. A 1.ª versão aceitava "citou um es_id" e rotulou de ataque uma
janela de 128 eventos benignos.

### Corrida noturna completa da empresa realista (2026-07-30, medido)

`migrar_tudo.py` ponta a ponta, fila completa (420 investigações: A 38, B 58, C 300,
D 24), 212 min, 0 erros de investigação, 28 s/inv. Artefactos em
`analises/migracao_noite_20260730/`. Resultado — **confirma o "não adotar" com mais dados**:

- Rótulos do RCA: 62 ataque / 188 normal / 170 incerto (60 % aceites); concordância com
  a verdade 93,7 % (treino) / 92,1 % (teste). Auditoria da linha de base aprovou as duas
  máquinas (0 % confirmação com evidência dura).
- Corpus: 527 janelas, **28 positivos** (vs 13 anteriores) + 93 negativos operacionais
  (estrato C corrido, que faltava). Otimizador: vencedora `r1_estrito_lmd`
  (estrito+LMD, como previsto); ronda 2 sem melhoria → parou sozinho.
- Teste final: AUC agregada 0,9682 (enganadora) | **dentro do WINDOWS10EVAL 0,7936 vs
  piso gzip 0,9697 → NÃO ADOTAR**. Duplicar os positivos (13→28) NÃO fechou o fosso
  para o piso — o estrangulamento é estrutural (1 só máquina com as duas classes),
  não o número de positivos. Reforça a necessidade do OpTC corrigido/SOCBED.
- ⚠️ Incidente: o Ollama morreu em silêncio (os 3 processos, sem rasto no Event Log) e
  a 1.ª passagem queimou a fila toda em 25 min com 420 linhas `erro` **que a retoma
  saltava**. Corrigido no `rotular_rca.py`: linhas `erro` são descartadas na retoma e
  repetidas, e ≥10 erros seguidos abortam com exit 1 (falha sistémica ≠ falha pontual).

### OpTC corrigido — adoção e o achado do sinal invertido (2026-07-30, medido)

Dataset: **DOI 10.57745/UXCWOC** (Inria), 4 dias transferidos para `D:\optc\`
(18, 22, 23, 24 — 426 GB, MD5 verificados). Rótulos por evento (UUID) no GitLab
`fmajorcz/a_new_hope_for_darpa_optc`, em `labelling/host/ground_truths/`.
**Cumpre os requisitos eliminatórios que o LMD falha** (ver `analises/requisitos_dataset.md`):
5 anfitriões com as duas classes, verdade por evento, período benigno anterior à
emulação, prevalência ~4,4 %, e G1 do atalho de ambiente a **47,4 %** (vs 87–100 %
em tudo o resto). Cenário 1 = dia 23 (17 hosts, movimento lateral PowerShell Empire).
⚠️ 7 dos 10 hosts do cenário 2 têm o ataque a atravessar para dia 25 — usar dia 24
sozinho trunca-os.

**Adaptador `migracao/adaptador_optc.py`** (eCAR objeto-ação → CSV Sysmon-like):
`PROCESS CREATE`/`SHELL COMMAND`→1, `FLOW START`→3, `MODULE LOAD`→7,
`THREAD REMOTE_CREATE`→8, `PROCESS OPEN`→10, `FILE`→11, `REGISTRY`→13.
Três armadilhas medidas, todas resolvidas:
1. `FLOW MESSAGE` fora (2,2 M eventos/host-dia, só 311 fluxos distintos) + dedup de
   5 min + exclusão de multicast/broadcast — senão a densidade é 6x a do Sysmon.
2. `EID 8` sem ator resolvido (kernel/System) fora: eram 18 323 de 26 000/dia. **Antes
   do filtro a CreateRemoteThread marcava 100 % das janelas benignas como ataque;
   depois dá 16/1499 nas de ataque e 0/2000 nas benignas.** A correção certa era o
   adaptador, não excluir a assinatura (que cheguei a fazer, e estava errado).
3. Timestamp com fuso (`...T00:00:00.099-04:00`) → o ES rejeitou **3 751 881 de
   3 751 881** documentos. O mapping só aceita `yyyy-MM-dd HH:mm:ss[.SSSSSS]`.

**O achado: neste dataset o sinal está INVERTIDO.** AUC contra a verdade nas 34 093
janelas operacionais: 0,0446 / 0,1712 / 0,0601 / 0,0718 (detetor de uma classe) e
0,0645 / 0,1162 / 0,0554 / 0,1349 (piso gzip) — invertidas dariam 0,83–0,95.
**As janelas de ataque comprimem MELHOR que as benignas**: o Empire faz beaconing
repetitivo, a atividade benigna de um posto é variada. A premissa "anomalia = mais
improvável" **não é universal** — vale para o LMD, não para o OpTC.

Consequência operacional: a fila construída por pontuação decrescente continha
**29 das 1 499 janelas de ataque (2 %)** e o estrato A_candidato **zero** → corpus com
0 positivos → gate de dimensão bloqueou. Duas correções, nenhuma usa rótulos:
- **amostrar os DOIS extremos** por anfitrião (`A_alto` + `A_baixo`): é o RCA que
  revela a direção pela evidência que encontra, e em produção a direção é desconhecida;
- **estrato `A_assinatura`** (triagem pelas 22 assinaturas): 210 janelas, **28 % de
  precisão contra 4,4 % de base**, cobre 4 dos 5 anfitriões atacados.
  ⚠️ Declarar: os positivos passam a vir de janelas com IoC conhecido — o modelo
  aprende variantes desses, não ataques inéditos.
**As 22 assinaturas do LMD não servem para o OpTC** (medido no texto REAL que o
rotulador vê, via `texto_dos_eventos` sobre os logs do ES — ver armadilha abaixo):
a `CreateRemoteThread` casa em **48/60 janelas benignas e 38/60 de ataque** (o índice
tem 45 946 EID 8 benignos contra 528 maliciosos) e as restantes cobrem ~2 %. Corrigido
com `ASSINATURAS_EXCLUIR=CreateRemoteThread` + 6 assinaturas novas
(`ASSINATURAS_MEMORIA` em `assinaturas.py`), escolhidas por serem IoC canónicos de
execução em memória e validadas pela taxa-base em 2,14 M eventos benignos — todas dão
**zero**. Duas candidatas da mesma lista foram rejeitadas por esse critério
(`lsass|credential` dá 0,80 % de base; `sleep+random` não casa nada).
Resultado: **49/60 janelas de ataque com assinatura vs 0/60 benignas** (era 38 vs 48).
Triagem sobre as 34 093 janelas operacionais: 1 462 janelas, **87 % de precisão,
85 % de recall**. Fila final: 1 050 investigações com 334 ataques reais (32 %).

⚠️ **Armadilha de método (custou duas corridas)**: medir assinaturas sobre a coluna
`Content` das janelas dá resultados FALSOS — o formato é diferente do que o
`rotular_rca.py` vê. A regex `EventID 8\b` casa em `texto_dos_eventos(logs_do_ES)` e
não no `Content`, e por isso a CreateRemoteThread parecia dar 0/2000 benignas quando
na realidade dá 48/60. **Qualquer validação de assinatura tem de usar
`texto_dos_eventos()` sobre os logs vindos do Elasticsearch.**

### Resultado da corrida OpTC (2026-07-31, medido) — o corpus certo, empate no piso

Ciclo completo, 566 min, 1 050 investigações, 2 erros. Artefactos em
`analises/migracao_optc_20260731/`.

- **Rótulos: 307 ataque / 212 normal (49 % aceites), concordância com a verdade
  99,4 % (treino) e 97,0 % (teste)** — o melhor de sempre, sem rótulo humano.
- **Corpus: 3 049 janelas de treino com 152 ataques, e as SETE máquinas com as duas
  classes** (27–30 ataques em cada uma das 5 atacadas). É a primeira vez que o projeto
  tem a propriedade estrutural da `sec:res-adocao`; o LMD dava 1 máquina e 28 positivos.
- Auditoria da linha de base aprovou as 7 (0 % de confirmação com evidência dura).
- Vencedora `r1_estrito_lmd` (o otimizador parou por atingir o critério, não por
  orçamento). Ponto de operação: **precisão 97,7 % | recall 54,5 % | F1 70,0 %**.

**Veredicto honesto: NÃO ADOTAR AINDA — empate técnico com o piso trivial.**

| máquina | modelo | gzip cru | **gzip efetivo** | vencedor |
|---|---|---|---|---|
| 0104 | 0,9141 | 0,0625 | **0,9375** | piso |
| 0201 | 0,8111 | 0,0667 | **0,9333** | piso |
| 0205 | 0,8333 | 0,1212 | **0,8788** | piso |
| 0402 | 0,7292 | 0,4167 | **0,5833** | modelo |
| 0660 | 0,9333 | 0,1778 | **0,8222** | modelo |
| média | **0,8442** | — | **0,8310** | 2 vitórias em 5 |

⚠️ **Bug corrigido no `avaliar.py` (2026-07-31)**: comparava o modelo com a AUC **crua**
do gzip. Com o sinal invertido deste dataset isso dava piso 0,06 e imprimia **ADOTAR**
quando o piso real era 0,94. Passou a usar a **AUC efetiva** `max(auc, 1-auc)` — a
mesma definição do `controlo_trivial.py` e do gate G2 — e a exigir vitória em TODAS as
máquinas; empate parcial imprime "NÃO ADOTAR AINDA". **É a decisão do piso trivial a
apanhar um falso positivo do próprio pipeline.**

Leitura: o ciclo de auto-rotulagem está validado (99,4 %) e o modelo aprende
comportamento e não identidade (AUC 0,73–0,93 dentro de cada máquina, com todas a
terem as duas classes — o atalho está excluído por construção). O que falta é margem
sobre o compressor.

### v2 — mais positivos NÃO fecham o fosso (2026-07-31, medido)

Fila ampliada em 483 investigações (**91 % de aceitação**, 440 positivos), reaproveitando
os 1 050 rótulos anteriores pela retoma. Corpus: **373 ataques no treino** (era 152),
59–90 por máquina, concordância 98,8 %. Vencedora `r1_fraco_lmd`.

| | v1 (152 pos.) | v2 (373 pos.) |
|---|---|---|
| vitórias sobre o piso efetivo (teste do pipeline) | 2/5 | 3/5 |
| **avaliação honesta (janelas operacionais)** | — | **3/5, média 0,8986 vs piso 0,9069** |
| recall \| precisão | 54,5 % \| 97,7 % | 49,7 % \| 98,9 % |

**Duplicar os positivos move 2/5 → 3/5 mas não muda a média: o modelo continua a
empatar com o gzip.** Duas corridas independentes com a mesma conclusão — o
estrangulamento não é o número de positivos.

⚠️ **Enviesamento do conjunto de teste (importante para reportar)**: o corpus de teste é
feito das janelas que o RCA investigou, e essas foram escolhidas por terem assinatura
dura — são os ataques FÁCEIS, que o compressor também separa trivialmente. O piso sobe
de ~0,88 (universo real, prevalência 4,4 %) para 0,97–1,00 nesse teste. **Qualquer
número do `avaliar.py` sobre o corpus tem de ser confirmado em amostra das janelas
operacionais** — `analises/migracao_optc_20260731/avaliar_honesto.py`.

Bug gémeo corrigido no `otimizar.py` (usava o piso cru como o `avaliar.py`); era por
isso que o rodapé imprimia "ADOTAR" com piso 0,17 enquanto a avaliação dizia o contrário.

### LOO no OpTC (2026-07-31, medido) — **o resultado que o LMD nunca permitiu**

A pergunta da tese ("generaliza a uma máquina nova?") só é respondível com várias
máquinas com as duas classes. Treino sem um anfitrião, avaliação exclusivamente nele,
com os dois controlos na MESMA amostra. Scripts: `loo_optc.py` + `avaliar_loo.py` em
`analises/migracao_optc_20260731/`.

| anfitrião retido | piso gzip ef. | **LOO (fora do treino)** | produção (no treino) | Δ |
|---|---|---|---|---|
| SysClient0201 (1 000 janelas) | 0,8812 | **0,8008** | 0,7910 | **+0,0098** |
| SysClient0660 (691 janelas) | 0,8796 | **0,8617** | 0,8614 | **+0,0003** |

**1. Retirar o anfitrião do treino NÃO degrada o desempenho nele** — duas medições
independentes, diferenças de 0,01 e 0,0003 (ruído). O modelo aprende comportamento
transferível, não identidade de máquina. **Contraste direto com o LMD**, onde o LOO
colapsava para AUC 0,4984 (acaso) e a especificidade era 0 %. A causa era a que a
decisão 6 identificou: lá cada máquina era quase toda de uma classe; aqui as sete têm
as duas. **É a confirmação experimental da `sec:res-adocao`.**

**2. Corolário que explica tudo o resto**: se o modelo treinado SEM a máquina é tão bom
como o treinado COM ela, os dados dessa máquina não acrescentam nada — ele já saturou.
Isso explica porque duplicar os positivos (152→373) não mexeu na média: **o teto não é
de dados, é de representação**.

**3. E o teto está abaixo do compressor** (0,80/0,86 vs 0,88). Veredicto final:
**o ciclo de migração automática funciona e generaliza, mas o detetor não é adotável** —
um `gzip` sem treino nenhum continua a separar melhor. Reforça o resultado do piso
trivial (2026-07-28) no cenário mais favorável que o projeto conseguiu montar.

### A readaptação é DESTRUTIVA — não trocar a base para o OpTC (2026-07-31, medido)

Pergunta do utilizador: o conhecimento base do LogLLM devia passar a ser o OpTC, para
"ficar generalizável de base"? Medido no test split do LMD (as mesmas 5 160 janelas):

| ponto de controlo | VN/FP/FN/VP | F1 anomalia |
|---|---|---|
| `resultados_lmd_final` (base atual) | 4044/47/32/1037 | **96,33 %** |
| `resultados_optc_r1_fraco_lmd` (migrado p/ OpTC) | 4089/2/1054/15 | **2,76 %** |

**Esquecimento catastrófico: o modelo migrado deteta 15 de 1 069 anomalias do LMD
(recall 1,4 %).** A LoRA da empresa sobrescreve a representação anterior; a base não é
conhecimento acumulável, é um ponto de partida que a readaptação consome.

Três consequências:
1. **Uma base OpTC não seria "mais generalizável" — seria especializada no OpTC.** A
   pergunta assenta numa premissa que a medição refuta.
2. **Cada organização precisa do seu adaptador** (é o desenho do `migracao/`, agora com
   evidência): não há um detetor único que sirva várias, e isso deve ser declarado.
3. O papel da base é dar **representação** (ler texto de logs Windows), não deteção
   transferível: partir do LMD dá AUC 0,81–0,93 no OpTC, de raiz dá 0,4554 (acaso).

Argumentos adicionais contra trocar (não medidos, mas decisivos): o OpTC que temos é
eCAR passado pelo `adaptador_optc.py` — `commandinvocation(...)` do ScriptBlock logging,
caminhos convertidos de `\Device\HarddiskVolume`, 7 tipos de evento excluídos — pelo que
uma base treinada nele aprenderia as convenções do adaptador e não Sysmon nativo; e
trocá-la obrigaria a refazer o eval estático, a comparação com a RF e o LOO do LMD,
deixando a tese sem um segundo conjunto para demonstrar a migração.
**Decisão: manter o LMD como base e tratar o OpTC como organização nova** — que é
literalmente o que é. Base combinada LMD+OpTC fica como trabalho futuro (tem mérito,
mas o LOO mostra que o modelo satura, pelo que o ganho esperado é pequeno).

### ⚠️ ARTEFACTO DE COMPRIMENTO NO OpTC (2026-08-01, medido) — anula o "teto de representação"

Detalhe: `analises/artefacto_comprimento_optc.md`. Scripts em `scripts/experiencias/`.

**O veredicto "empata com o piso gzip, o teto é de representação" estava errado, e o
defeito é do banco de ensaio.** Nas janelas do OpTC o **número de caracteres** dá AUC
**0,9750** (1,0000 em dois anfitriões) — melhor que qualquer modelo do projeto. O piso da
tese usa só o gzip (0,9069), que é o controlo **mais fraco** neste conjunto.

- **Não é janelamento**: todas as janelas têm 128 eventos, AUC do nº de eventos = 0,5000.
- **É o texto por evento**: 70 caracteres nas benignas contra **585–1115** nas de ataque.
  Causa: o `adaptador_optc.py` copia inteiro o ScriptBlock logging do PowerShell, e a
  emulação é PowerShell Empire.
- **Dois terços do desempenho medido eram comprimento**: resíduo depois de retirar
  log(nchar) cai de 0,83–0,95 para **0,53–0,82**; correlação modelo↔log(nchar) = 0,58.

**Medição correta, por emparelhamento de comprimento** (com as 449 janelas do corpus de
treino excluídas por hash):

| calibre | nchar | gzip | **modelo** | vitórias |
|---|---|---|---|---|
| 0,15 / 0,10 / 0,05 / 0,02 | 0,56–0,58 | 0,61–0,66 | **0,879–0,887** | **3/3 em todos** |

→ **O modelo tem sinal próprio e bate o trivial por ~0,25 de AUC.** Mas só 3 dos 5
anfitriões admitem a comparação: em 0104 e 0205, **94–97 % das janelas de ataque são
separáveis com uma régua**.

**Correção na origem, medida**: limite de 200 caracteres por evento na serialização deixa
o benigno intacto (69 vs 71), **elimina o artefacto no gzip** (0,89 → 0,59) e corta o do
comprimento (0,975 → 0,81); não o anula, porque os eventos de ataque continuam 45 % mais
longos mesmo truncados.

⚠️ **REGRAS QUE PASSAM A VALER**:
1. **O piso trivial é o MÁXIMO sobre as estatísticas triviais**, nunca uma escolhida à
   partida. O `avaliar.py` e o `otimizar.py` usam só o gzip — está errado.
2. **Qualquer AUC neste domínio tem de vir acompanhada da versão emparelhada por
   comprimento.** Sem isso não se distingue deteção de contagem de caracteres.
3. **O LOO do OpTC fica em suspeição parcial** — "retirar o anfitrião não degrada" é o que
   se esperaria de um modelo que aprendeu comprimento, que transfere trivialmente.

**Subproduto reutilizável**: a direção de um sinal trivial pode ser fixada **sem verdade**,
com os rótulos automáticos do RCA (`orientar_piso.py`). Medido: gzip decrescente, nchar
crescente, uma classe decrescente — as três iguais ao que a verdade daria, e estáveis nas
5 máquinas. Resolve o problema de o `max(auc, 1-auc)` precisar de rótulos que em produção
não existem.

### Ciclo com limite de 200 caracteres/evento (2026-08-01, executado)

Corpus truncado + re-treino a partir do LMD (`resultados_optc_cap200`, **7,1 min**,
exatidão 87,7 %) + avaliação em 3 439 janelas operacionais (449 do treino excluídas).

1. **O re-treino NÃO foi o que resolveu.** Modelo novo 0,8451 (2/5) vs modelo anterior
   pontuado no mesmo texto limitado 0,8489 (2/5). O ganho vem de **avaliar** com limite,
   que baixa o piso de ~0,99 para **0,8302**, não de treinar com limite.
2. **Com o limite, o emparelhamento cobre as 5 máquinas** (antes só 3) e o modelo ganha em
   todas: **0,826 contra 0,535 (nchar) e 0,573 (gzip)**. O sinal próprio está estabelecido.
3. **Sistema que atinge o critério: `modelo + n.º caracteres`** (média de ordens, pesos
   iguais, direção do nchar vinda do RCA): **0,9120 contra piso 0,8302, 5/5**.
   ⚠️ Acrescentar o gzip **piora** (3/5) — aqui é o controlo fraco e injeta ruído.
4. **Robustez**: *bootstrap* emparelhado dá P(margem>0) de 100/100/99,8/100 % em quatro
   anfitriões, mas **88,4 % em 0660, com IC [−0,008, +0,032] a incluir zero**.
   Metade/metade: 5/5 nas duas. → **4 de 5 decisivos, o quinto empate dentro do ruído.**

⚠️ Declarar sempre: cinco sistemas ensaiados e reporta-se o que passa (comparação
múltipla); e o limite de 200 foi escolhido por medição no mesmo conjunto.

### RESULTADO ROBUSTO — o modelo separa por comportamento, não por comprimento (2026-08-01)

Este é o resultado a reportar. Substitui o veredicto "empata com o piso".

**Nas janelas emparelhadas por comprimento** (confundidor provadamente neutralizado: nº de
caracteres a 0,52–0,57), **os três pontos de controlo treinados independentemente batem o
melhor controlo trivial nas cinco máquinas**: modelo ≈ **0,83** contra piso ≈ **0,59**.

Resiste a tudo o que se lhe fez:
- **20 sementes de emparelhamento**: 0,8301 (mín 0,8174, máx 0,8430) vs piso 0,5840;
  **5/5 na pior semente**.
- **4 calibres** (±22 % a ±2 %): 0,821–0,836 vs 0,552–0,614; **5/5 em todos**.
- ***Bootstrap*** (2 000×): margens **+0,20 a +0,32**, **todos os IC 95 % excluem zero**,
  P(margem>0) ≥ 99,1 % nas cinco.

**Ablação que confirma a leitura**: treinou-se um modelo sobre corpus **equilibrado em
comprimento** (AUC do nº de caracteres no treino: 0,7225 → **0,5258**). Ficou **pior**
(0,802 vs 0,832 do original). Se o desempenho viesse do comprimento, remover o atalho do
treino teria ajudado; o que houve foi perda de metade do corpus. **O modelo nunca dependeu
principalmente do comprimento.**

### LOO refeito com o comprimento controlado — substitui o resultado da tese

Treino sem o anfitrião (corpus limitado), avaliação emparelhada só nele:

| anfitrião | atq | **fora do treino** | piso | margem | IC 95 % | custo de retirar | IC do custo |
|---|---|---|---|---|---|---|---|
| 0201 | 149 | **0,7562** | 0,5681 | **+0,1880** | [+0,100, +0,250] | −0,0289 | [−0,061, **+0,002**] |
| 0660 | 39 | **0,8060** | 0,6015 | **+0,2045** | [+0,034, +0,311] | −0,0129 | [−0,040, **+0,013**] |

**O modelo que nunca viu a máquina bate o controlo trivial nela, com os dois intervalos
estritamente positivos. O custo de retirar o anfitrião é de 1 a 3 pontos e não é
distinguível de zero.**

⚠️ A afirmação antiga (+0,0098 / +0,0003, sem controlo) era suspeita por ser perfeita
demais — é o que um modelo que aprendesse comprimento produziria. A versão nova é mais
fraca no ponto estimado e **muito mais forte como evidência**.

### Os quatro pendentes, executados (2026-08-01, noite)

**1. O limite está na origem.** `comum.py`: `LIMITE_EVENTO` (env
`MIGRACAO_MAX_CHARS_EVENTO`) aplicado na `ingestao.py` antes do janelamento — a
verificação de paridade continua válida porque opera sobre a mesma lista de frases.
`adaptador_optc.py`: `MAX_TEXTO` (env `OPTC_MAX_TEXTO`) sobre `CommandLine`,
`ParentCommandLine`, `Details`. ⚠️ O `gerar_janelas_lmd.py` **não foi tocado** (partilhado
com a tese).

**2. O piso é o máximo sobre os triviais.** `comum.py` ganhou `piso_trivial()` (devolve o
valor **e** a estatística vencedora) e `indices_emparelhados()`. O `avaliar.py` usa-o por
anfitrião e tem agora **bloco de avaliação emparelhada obrigatório**; o `otimizar.py` lê o
piso novo com recuo para o antigo.

**3. O limite validado fora da amostra — a regra dá 150, não 200.** Regra: *menor limite
que preserve ≥95 % do texto benigno*, medida **só em benignas** (logo implantável).
**As duas divisões de anfitriões escolhem 150 independentemente.** Nos anfitriões que não
participaram: retenção do benigno 93–97 %, caracteres/evento nos ataques **585–1115 → 78–112**,
gzip a cair 0,26–0,36 e a aterrar em 0,57–0,62.

**O valor derivado por regra bate o escolhido a olho.** Ciclo refeito a 150:

| | fluxo completo (modelo/piso, vit.) | emparelhado (modelo/piso, vit.) |
|---|---|---|
| L=200 (a olho) | 0,8451 / 0,8302 — 2/5 | 0,8276 / 0,5857 — 5/5 |
| **L=150 (por regra)** | **0,8525 / 0,8117 — 3/5** | **0,8384 / 0,5819 — 5/5** |

→ **`LIMITE_EVENTO` e `MAX_TEXTO` devem passar a 150** (estão a 200; a diferença é
pequena mas 150 é o valor com critério). As duas derrotas no fluxo completo (0205 e 0660)
são onde o resíduo do nº de caracteres continua alto (0,88 e 0,93) — aí os comandos do
atacante são genuinamente mais longos e isso não é artefacto removível.

**4. LOO nas CINCO máquinas, com comprimento controlado:**

| anfitrião | piso | **fora do treino** | margem | IC 95 % | custo de retirar |
|---|---|---|---|---|---|
| 0104 | 0,5498 | **0,8906** | +0,3408 | [+0,199, +0,404] | +0,0150 |
| 0201 | 0,5681 | **0,7562** | +0,1880 | [+0,100, +0,251] | −0,0289 |
| 0205 | 0,5680 | **0,8391** | +0,2711 | [+0,107, +0,375] | +0,0079 |
| 0402 | 0,6410 | **0,7747** | +0,1336 | [+0,073, +0,198] | −0,0524 |
| 0660 | 0,6015 | **0,8060** | +0,2045 | [+0,022, +0,306] | −0,0129 |

**Os cinco IC da margem excluem zero** (média: fora 0,813 vs piso 0,586). Custo de retirar
o anfitrião: **só o 0402 é real** (IC [−0,086, −0,018], ~5 pontos); nos outros quatro é
ruído e em dois é positivo. Média −0,014.

### Procura automática de combinações — como fazê-la sem se enganar

59 combinações ensaiadas, com quem **escolhe** separado de quem **mede**.

| | naive (tudo) | honesto (metade→metade) | custo da procura |
|---|---|---|---|
| fluxo completo | +0,0817 | +0,0761 | +0,0056 |
| emparelhado | +0,2579 | +0,2492 | +0,0087 |

⚠️ **Regra**: nunca reportar o melhor de N sistemas medido nos mesmos dados em que foi
escolhido. Aqui a inflação é pequena e as duas divisões convergem sozinhas em
`m_cap200 + n_chars` — mas **na avaliação emparelhada a procura não acrescenta nada**
(modelo sozinho +0,2554 contra +0,2579 da melhor de 59). No regime em que a medição é
limpa, o resultado não depende de escolhas do investigador.

### Teste com dados externos reais (APT29, MITRE evals)

`OTRF/Security-Datasets`, 4 máquinas `dmevals.local`, 143 884 eventos Sysmon, **sem
rótulos**. Correu em 36 s e os gates recusaram-no corretamente (atalho 87,2 %, uma máquina
sem linha de base, rho −0,54). Expôs 3 bugs: gate G1 passava sem rótulos; CSV do RCA
desalinhado (append com chaves variáveis); **exportações reais misturam canais
Sysmon/Security/PowerShell e os EventID COLIDEM** (filtro `--canal`, default sysmon).

⚠️ **Ollama não larga a VRAM** com `keep_alive:0` nem `ollama stop`: o `llama-server.exe`
respawna. Para treinar é preciso matar `ollama.exe` + `ollama app.exe` + `llama-server.exe`
e repor depois (`ollama app.exe`).

## Como o utilizador trabalha comigo

- Português de Portugal, direto, quer números e evidência dos JSONL antes de opiniões.
- "Não mexas no código do serviço" é o modo por omissão — mudanças ao daemon/prompt só
  com pedido explícito. Scripts offline e análise são sempre bem-vindos.
- Validar sempre alterações com dados reais (eval.py, replay dos JSONL) antes de adotar.
- Todas as alterações que fizeres, têm que estar fundamentadas com provas empiricas, se
  uma função não tiver bom rendimento, verifica os resultados da função, o output e faz
  debug com isso.
- Na escrita da dissertação/documentação: explicar sempre o PORQUÊ e o PORQUÊ-NÃO de
  cada escolha técnica (porque estes campos/parâmetros e não outros, com que critério),
  e usar exemplos práticos concretos (logs antes/depois, excertos reais) ao longo do
  texto — pedido explícito de 2026-07-18; ver Convenções no CLAUDE.md da tese.
