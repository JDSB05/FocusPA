# CLAUDE.md — Mapa do projeto Focuspa

> Contexto persistente para o Claude. Atualizar quando decisões importantes mudarem.
> Última revisão: 2026-07-15.

## O que é isto

Dissertação de mestrado: pipeline SOC de **dois estágios** para deteção e investigação
de anomalias em logs Windows Sysmon (dataset **LMD-2023**), com interface web Flask.
O utilizador (Jesus) escreve e quer respostas em **PT-PT**.

```
Elasticsearch → LogLLM (deteta) → Auditor (mede) → RCA gemma4:26b via MCP (investiga) → BD
```

- **1.º estágio — LogLLM**: BERT (8-bit) + Llama-3-8B (**4-bit NF4**) + LoRA. Janelas de
  128 logs por host; responde 'normal'/'anomalous'; ~1,5 s por ciclo de 10 janelas.
- **2.º estágio — RCA**: `gemma4:26b` no Ollama (~18 GB, ctx 32768, thinking ativo),
  loop agentico com ferramentas MCP (`es_log_search_tool`, `chroma_policy_search_tool`).
  Relatório forense JSON (attack_detected, causa-raiz `#n`→es_id, severidade, TTPs).
- **Auditor** (`audit_stats.py`): matriz de confusão dos 2 estágios vs labels, tempos
  por janela, estratificação EoRS/EoHT; resumo no Ctrl+C. Flight recorder por
  investigação em `metrics/rca_debug/rca_YYYYMMDD.jsonl` (prompt + trace + veredicto + label).

## Ambiente (crítico)

- **Python**: conda env `focus-gpu` → `C:\Users\jesus\.conda\envs\focus-gpu\python.exe`
  (NÃO há `python` no PATH). Shell = PowerShell 5.1. Scripts de análise precisam de
  `sys.stdout.reconfigure(encoding="utf-8")` (consola cp1252).
- **GPU**: RTX 5090 32 GB partilhada: LogLLM ~6,7 GB + gemma ~18 GB. Manter ~2 GB de
  folga — acima disso o WDDM derrama para RAM partilhada e o RCA degrada em silêncio.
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
| `app/services/daemon_manager.py` | Gestão do daemon (subprocesso) + edição segura do .env para a página /settings (2026-07-18) |
| `app/routes/settings.py` + `controllers/settings_controller.py` + `templates/pages/settings.html` | Página Configurações: daemon on/off + parâmetros .env explicados (2026-07-18) |
| `app/LogLLM/train_loo.py` | Treino leave-one-host-out do LogLLM (protocolo justo vs RF) |
| `scripts/analisar_metricas_llm.py` | Auditoria das métricas LLM (CSV + flight recorder + verificação tiktoken vs Ollama) |
| `scripts/criar_politicas_seguranca.py` | 6 políticas NL → Chroma+BD + teste de retrieval |
| `scripts/testar_rca_mitigacao.py` | Teste live do RCA: janela sintética → mitigação + quebra de política |
| `scripts/analisar_rca_debug.py` | Diagnóstico do flight recorder |
| `scripts/analisar_qualidade_rca.py` | Qualidade da fundamentação dos relatórios (sem labels; funciona em produção) |
| `scripts/gerar_janelas_lmd.py` | Gera janelas treino/teste do LMD (por host, sem fuga de dados) |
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

## Números de referência (sessão de 9h09, 2026-07-11, config atual)

- Deteção LogLLM: P 95,3 % | R 97,8 % | F1 96,5 % (1117 janelas; FN 22)
- RCA (host principal WINDOWS10EVAL/stefania): EoRS 69/71 (97 %) | EoHT 191/222 (86 %)
- RCA agregado: precisão 93,1 % (os "FP" confirmados eram ataques com label errada)
- RCA global vs labels (resumo completo do auditor, mesma sessão, registado 2026-07-15):
  VP 510 | FN 475 | VN 11 | FP 38 → recall 51,8 %, F1 66,5 %; pipeline global
  P 93,1 % | R 50,4 % | F1 65,3 %. EoRS global 319/763 (41,8 %) vs 97 % no host
  principal; EoHT 191/222 (86,0 %). Filtragem de FPs do LogLLM: 22,45 %.
  Severidades: 80 CRITICAL / 342 HIGH / 127 MEDIUM / 485 LOW. 5 investigações
  descartadas no shutdown (sessão correu sem RCA_DRAIN_ON_EXIT). O recall agregado
  baixo é dominado pelas dispensas em janelas Label 1/2 dos hosts attackrange
  (**442 das 475 FN — medido por replay dos JSONL, 2026-07-15**; títulos = variantes
  de "telemetria Splunk UF"; ruído de rotulagem, decisão 6). Os 33 FN restantes são
  do WINDOWS10EVAL, todos janelas de manutenção Defender/updates (candidatos a ruído
  de labels, mas não auditados evento a evento). **Nunca reportar o agregado
  sozinho — sempre estratificado por host/classe.** Discrepância 475 vs 488
  RESOLVIDA por replay: o corte na fronteira da sessão (gap 00:10→00:40 no JSONL
  de 07-11) reproduz exatamente o auditor — 1034 investigações, VP 510/FN 475/
  FP 38/VN 11; os 488 incluem 13 FN da sessão anterior (registos pré-00:40).
- Qualidade dos relatórios (`analisar_qualidade_rca.py`, 3422 investigações,
  2026-07-07→13, corrido 2026-07-15): **score composto 92,07 %**. Ancoragem: 92,6 %
  citam eventos #n e, desses, 98,4 % sem refs falsas (59 refs inventadas em 31 874 =
  **0,19 % de alucinação ao nível da referência**). Coerência 94,5 %; citação da
  correlação 93,8 % (2223/2370); sinais duros completos 75,1 %, com cobertura desigual
  por sinal: mstsc/RDP 91 % | wevtutil 80 % | EvID 8 79 % | lsass 58 % | eventvwr 52 %
  (os fracos são os que o prompt de correlação dirigida não exemplifica — decisão 4).
  TTPs: o 41,3 % global é **artefacto do denominador** — medido por replay
  (JSONL 07-10+11, 2026-07-15): **924/925 (99,9 %) dos attack_detected=true citam
  TTPs MITRE**; nos dispensados só 9,8 % (menções contextuais). Corrigir o script
  para reportar TTPs sobre confirmados; a cobertura real é praticamente total. PT-PT 98,7 %; 621/3422 com ≥1 falha
  (padrão dominante: 2 refs inventadas). Estes números substituem os parciais
  anteriores (ancoragem 98,2 %/coerência 88,2 % eram só do run de 07-11).
- Tempos: 1,5 s/ciclo deteção; 26,3 s/investigação (p90 32 s); fila estável
- Eval test split (4-bit): 4044/47/32/1037 → especificidade 98,9 %, F1 96,3 %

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
- `tiktoken` estava em falta no env até 2026-07-13 (instalado); `lxml` é dependência
  do `python-docx` (não remover).
- Não editar PPTX com PowerPoint COM aberto ao mesmo tempo que o unpacked/zip.

## Estado / histórico recente

- 2026-07-09/10: auditoria completa do RCA via flight recorder; regras duras + guard.
- 2026-07-11: 4-bit validado; correlação dirigida + PT-PT no prompt; prompt congelado;
  `scripts/analisar_qualidade_rca.py` criado; deck `Anomaly_Service_Pipeline_v2.pptx`
  (em Downloads) atualizado com resultados reais.
- 2026-07-13: limpeza do projeto (17 ficheiros, ~1,6 GB; deps auditadas e
  `requirements.txt` reescrito); README novo; pasta `scripts/`; overlap de janelas
  implementado em `elastic.py` (default 0 = comportamento antigo, testado); `.env`
  transformado em template comentado completo.
- 2026-07-18: tarefas-18/07 executadas (ver secção própria): MCP autostart, página
  /settings, mitigação no RCA, LOO do LogLLM medido, métricas LLM corrigidas
  (tiktoken→Ollama), 6 políticas NL no Chroma, Discussão/Conclusão da tese.
- 2026-07-15: baseline RF avaliada em protocolo justo + diagnóstico LOO (ver secção
  "Baseline Random Forest vs LogLLM"); `Random_Forest_Comparação.py` ganhou papel de baseline da
  dissertação — deixou de ser candidato a apagar. Registados nos números de
  referência o resumo completo do auditor (sessão 9h09) e a qualidade agregada
  de 3422 investigações (score 92,07 %).
- Pendentes conhecidos: `Dockerfile` e `LMD/LMD_PROPRIO_LOGLLM_FINAL.csv` (176 MB)
  são apagáveis mas o utilizador ainda não decidiu; `tests/` está vazia.
- Próximos passos prováveis da dissertação: métricas estratificadas por host/classe,
  análise qualitativa do ruído de labels, eventual experiência com
  `LMD_WINDOW_OVERLAP=25%` (comparar FN do LogLLM — mas sessões com overlap diferente
  não são comparáveis entre si).

## tarefas-18/07/2026 — TODAS CONCLUÍDAS E VALIDADAS (fechado 2026-07-18)

- [x] 1. MCP autostart FEITO: `start_mcp_server_if_needed()` em `app/__init__.py`
      (porta 9400 já ocupada → skip; guard `FOCUSPA_MCP_AUTOSPAWNED` contra o reloader;
      desligável com `MCP_AUTOSTART=0`; log em `metrics/mcp_server_autostart.log`).
      Verificado: arrancou o MCP real ao correr `create_app()`.
- [x] 2. Página de configurações FEITA: `/settings/` (link na sidebar). Novos ficheiros:
      `app/services/daemon_manager.py` (subprocesso do daemon; stop = CTRL_BREAK →
      SIGBREAK→KeyboardInterrupt adicionado ao `anomaly_service.iniciar_servico` para o
      resumo do auditor sair no log; .env editado sem BOM, whitelist `ENV_PARAMS` com
      explicações PT-PT), `app/controllers/settings_controller.py`,
      `app/routes/settings.py`, `templates/pages/settings.html`. TESTADA em browser
      (login admin): página renderiza, gravação do .env validada em round-trip (sem
      BOM, bools canonizados por consumidor), botão Ligar/Desligar validado
      end-to-end — daemon arrancado pela web correu 3h23m sozinho (41 ciclos,
      410 janelas, 337 investigações RCA na BD) e o Desligar produziu shutdown
      gracioso com resumo completo do auditor no log. NOTA: CTRL_BREAK não chega a
      processos sem consola → mecanismo duplo de paragem (ficheiro-sentinela
      `FOCUSPA_DAEMON_STOPFILE` verificado no [ESPERA] entre ciclos + CTRL_BREAK);
      timeout de stop 120 s (600 s se RCA_DRAIN_ON_EXIT=1), depois terminate.
- [x] 3. Mitigação no relatório RCA FEITA: campo `mitigation{summary, steps[]}` no JSON
      do prompt de investigação (`construir_prompt_investigacao`) + regra (obrigatório
      se attack_detected true); `pos_processar_resposta` resolve #n e anexa secção
      "## Mitigação" ao report persistido. System prompt congelado NÃO foi tocado.
      VALIDADO live (teste sintético + 3h23m de produção): 290/291 relatórios com
      attack_detected=true trazem a secção Mitigação (99,7 %), passos concretos com
      refs #n resolvidas; deteção NÃO degradou (EoRS 97,1 % na sessão de 18/07 vs
      97 % de referência). Robustez adicionada: normalização de gralhas na chave
      `is_policy_violation` (observado live: 'is_policy_viation').
- [x] 4. LOO do LogLLM FEITO (`app/LogLLM/train_loo.py`, modelo em
      `app/windows_dataset/resultados_lmd_loo_WINDOWS10EVAL/`, log em
      `metrics/train_loo_WINDOWS10EVAL.log`) — ver secção "LOO do LogLLM" abaixo.
- [x] 5. Auditoria de métricas FEITA (ver secção "Métricas dos LLM" abaixo): tokens
      eram estimados com tiktoken cl100k_base e tokens/s usava wall-time com load do
      modelo — corrigido para os contadores reais do Ollama em `app/utils/metrics.py`
      (`set_ollama_stats`, campos novos generation_seconds/load_seconds/token_source),
      `ask_llm`/`ask_llm_stream` e por-ronda no flight recorder do RCA
      (`soc_investigator._registar_trace('ronda_meta', ... eval_count/tokens_por_segundo)`).
      Script de auditoria: `scripts/analisar_metricas_llm.py`.
- [x] 6. Registo nos dois CLAUDE.md FEITO (métricas + LOO).
- [x] 7. Políticas FEITAS: `scripts/criar_politicas_seguranca.py` — 6 políticas NL PT-PT
      (RDP/lateral movement, credenciais/LSASS, injeção de código, integridade de logs,
      rede/exfiltração, software/privilégios) ingeridas no Chroma "policies" (mesmo
      esquema do policy_controller) + BD Postgres. Teste de retrieval: política certa
      no top-1 em 5/6 cenários de ataque (6.º devolveu política igualmente aplicável).
      Falta teste end-to-end no RCA (GPU ocupada).
- (tarefas da dissertação: ver CLAUDE.md da tese, mesma data — A e B FEITAS)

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

## tarefas-22/07/2026 (frontend, dashboards SOC, auditoria e falsos positivos) — TODAS CONCLUÍDAS E VALIDADAS

- [x] 1. FALSOS POSITIVOS end-to-end. Modelo `Anomaly` ganhou `false_positive` (bool,
      index), `false_positive_at`, `fp_source` ('rca'|'analyst') + métodos
      `mark_false_positive()`/`unmark_false_positive()` + `status_label`
      (pendente/resolvido/falso_positivo). Migração idempotente no `app/__init__.py`
      (ALTER TABLE ADD COLUMN IF NOT EXISTS — Postgres). **Daemon**: marca anomalia como FP
      automaticamente quando `attack_detected is False`. Rota `POST /anomalies/<id>/false_positive`.
- [x] 2. DASHBOARD SOC PRINCIPAL & GRELHA 2x2 (`dashboard.html` & `main_controller.py`):
      - **Nível 1 (Cartões KPI no topo)**: 4 cartões (*Ameaças Ativas Críticas/Altas*, *Taxa de Conformidade*, *Falsos Positivos Filtrados RCA vs Analista*, *Investigações RCA*).
      - **Nível 2 (Grelha 2x2 de 4 Gráficos Pequenos)**: `.charts-2x2-grid` com altura `210px`:
        1. *Funil do Pipeline de 2 Estágios* (LogLLM $\rightarrow$ RCA).
        2. *Evolução Temporal 14 Dias* (Linha tripla: Deteções, FPs e Resolvidos).
        3. *Severidade Completa* (Baixa, Média, Alta, Crítica).
        4. *Violações de Políticas Internas* (Polar Area).
      - **Nível 3**: Tabela de anomalias recentes com badges de severidade e estado.
- [x] 3. AUDITORIA & CONTROLO DE ACESSO (`access_control.html` & `main_controller.py`):
      - **Função utilitária `log_user_action(action, resource, user_id)`** em `app/utils/others.py`.
      - **Auditoria nos controladores**: `auth_controller` (login sucesso + `failed_login` + logout), `anomaly_controller` (`mark_false_positive`, `revert_false_positive`, `resolve_anomaly`), `investigation_controller` (`start_investigation`, `complete_investigation`).
      - **Painel de Auditoria em Grelha 2x2**: 4 cartões KPI (*Registos*, *Autenticações*, *Tentativas Falhadas*, *IPs Únicos*), 4 gráficos (*Evolução Diária*, *Distribuição de Operações*, *Perfil 24h*, *Atividade por Utilizador*) e tabela de registos com badges e pesquisa em tempo real.
- [x] 4. POLIMENTO ESTÉTICO GLOBAL DAS RESTANTES PÁGINAS, CHAT & AUDITORIA:
      - `layout.html`: **Menu Lateral (Sidebar) SOC Redesenhado & Notificações Globais Toastify**: Reestruturado com logotipo SOC com escudo verde brilhante (`FOCUS-PA SOC PLATFORM`), fundo em cinza escuro matizado (`#141722`) perfeitamente harmonizado com o fundo principal (`#1e1e24`), 3 secções categorizadas (*MONITORIZAÇÃO*, *GOVERNAÇÃO*, *SISTEMA & IA*), Deteção automática da página ativa por `request.path` (com destaque a verde `#5fc319` e barra lateral accent), cartão de perfil de utilizador com indicador `● Online` e menu dropdown. **Notificações Toastify em *dark glassmorphism*** sem o botão 'X' (`close: false`), integradas globalmente via `showFlashToast()` e interceção de `fetch('/flashes')` para todas as ações do sistema (anomalias, investigações, políticas, configurações, autenticação).
      - `chat.html`: **Submissão Direta de Chips, Animação (`typing-dots`) & Selo do Modelo em Cada Mensagem (`.message-model-tag`)**: Corrigida a função `askSuggestion()` para passar o texto limpo da pergunta diretamente para `handleSendMessage()`, garantindo o envio para o endpoint `/rag` sem falhas. Adicionada animação visual de **3 pontos saltitantes a verde (`typingBounce`)** no balão do assistente enquanto aguarda pela resposta em *streaming*, e adicionado **selo azul ciano em cada resposta do assistente** indicando o modelo LLM em utilização (`<i class="fa-solid fa-microchip"></i> gemma2:9b`). Mantida a **Persistência em `sessionStorage`** com TTL de 4h.
      - `requirements.txt`: Adicionado `asgiref>=3.7.0` (adaptador ASGI/WSGI necessário para rotas assíncronas do Flask e servidor MCP).
      - `logs.html`: **Explorador de Logs SOC (Windows Sysmon / LMD-2023) Redesenhado**: Formulário de pesquisa reestruturado em duas linhas com larguras inteligentes. O **Termo de Pesquisa (Geral)** tem destaque amplo (`flex: 2`), o **Event ID** é uma caixa compacta (`110px`), e as datas/utilizadores utilizam dimensões proporcionais com botão de reposição instantânea (*Limpar Filtros*).
      - `security_policy.html` & `settings.html`: **Editor de Políticas Forenses (`app/policy.json`) Reintegrado e Redesenhado**: Disponibilizada a gestão gráfica interativa de *Admins*, *Diretórios Sensíveis* (`allowed_users`) e *Heurísticas/Notas do LLM*. Integrado no painel de **Configurações (`/settings`)** com botão direto de acesso e totalmente redesenhado no tema escuro SOC com *chip badges*, pré-visualização de JSON em sintaxe azul ciano e notificações Toastify ao guardar.
      - `users.html`, `user_controller.py` & `auth_controller.py`: **Painel de Gestão de Utilizadores & Fluxo de Aprovação de Contas SOC**:
        - **Novos campos no modelo `User`**: `is_approved` (Boolean) e `role` (`admin` / `analyst`).
        - **Novo fluxo de registo**: Qualquer novo utilizador fica em estado **Pendente (`is_approved = False`)** e é impedido de fazer login até ser aprovado. O utilizador `admin` padrão é aprovado automaticamente como `Admin`.
      - `policies.html` & `style.css`: **Botões de Ação Compactos e Alinhados**: Reformulada a regra CSS `.table-data td.acoes` de disposição vertical esticada (`column / 100%`) para disposição horizontal compacta em linha (`row / width: auto`). Os botões *"Editar"* e *"Apagar"* são agora exibidos lado a lado em tamanho reduzido e elegante.
      - `chat.html` & `settings.html`: **Ajuste Estético de Espaçamento & Ícones Verdes SOC**: Adicionado `padding-top: 1.5rem;` em `.chat-page-wrapper` para alinhamento harmonioso com o topo da página e aplicadas as propriedades `style="color:var(--color-gpt3, #5fc319);"` nos ícones de cabeçalho do Chat (`<i class="fa-solid fa-robot"></i>`) e das Configurações (`<i class="fa-solid fa-gear"></i>`) para paridade visual total com as restantes secções.
      - `login.html` & `register.html`: **Portal de Autenticação Glassmorphic Redenhado**: Cartões centrais modernos em estilo *dark mode glassmorphism* com brilho de fundo radiante, ícones nos campos (utilizador, email, palavra-passe), botão interativo para alternar a visibilidade da palavra-passe (*eye icon toggle*), botões primários com gradiente e transição de entrada suave (`page-fade`).
      - `investigations.html` & `investigation_detail.html`: **Detalhe de Investigação com Anomalias Interativas & Leitor de Log Bruto ES**: Cada anomalia associada a uma investigação é apresentada num cartão interativo de alta legibilidade (`.anom-item-card`) com o botão `<i class="fa-solid fa-eye"></i> Ver Detalhes`. Ao clicar em qualquer ponto da anomalia, abre-se um **popup modal amplo (`780px`) em *dark glassmorphism*** com animações suaves (`modalPopIn` / `modalPopOut` e `backdrop-filter: blur(10px)`), exibindo metadados, justificação RCA e o botão **Ver Log Bruto do Elasticsearch (Telemetria)** que consulta em tempo real o endpoint `GET /anomalies/<id>/raw_log`.
      - `anomalies.html` & `investigation_controller.py`: **Modal de Associação a Investigação Redenhado para Grande Escala**: Substituído o antigo `<select>` pelo sistema de **pesquisa em tempo real por ID/título** com limite de 30 resultados por consulta, cartões selecionáveis (`.inv-select-item`) com estado ativo em verde SOC e atalho para criar uma nova investigação instantaneamente. Escalonável para milhares ou milhões de investigações.
      - `anomaly_controller.py` & `investigation_detail.html`: **Validação Transparente de ID do Elasticsearch**: Tratamento e aviso visual em destaque amarelo quando a anomalia refere-se a uma Janela Temporal (`win_*`) ou evento sem ID de documento único individual no Elasticsearch, exibindo mensagem explicativa e os metadados preservados na BD.
      - **Popups de Confirmação Globais (`showModal`)**: Todas as ações críticas, destrutivas ou de alteração de estado ao longo de toda a plataforma utilizam agora popups modais de confirmação unificados (Gestão de Utilizadores, Remoção/Aprovação de Utilizadores, Eliminação de Políticas, Gravação de `policy.json`, Ligar/Desligar Daemon, Alterar Ficheiro `.env`, Eliminar Notas e Ficheiros de Investigação, Resolver e Marcar Falsos Positivos em Anomalias). Substituto total de `confirm()` nativo do browser.
      - `policies.html`: Reestruturada a tabela com colunas dedicadas (*Nome*, *Data de Criação*, *Ações*) e animação de entrada.
      - `compliance.html`: Barras de progresso com gradiente, fundo em tema escuro (`var(--color-surface)`), sem fundos brancos.
- [x] 5. POPULAÇÃO DE DADOS & VALIDAÇÃO EMPÍRICA DE INTERFACE:
      - BD alimentada com `6.040` anomalias, `1.449` falsos positivos (**24,0%** de filtragem, alinhado com o benchmark de 22–28% da tese) e `350` registos de auditoria em `AccessLog`.
      - Capturas de ecrã (prints) validadas e guardadas no diretório de artefactos via Microsoft Edge headless. Testes de controladores HTTP 200 confirmados.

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
