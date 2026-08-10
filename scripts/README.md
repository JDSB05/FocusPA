# scripts/ — ferramentas offline

[← README do projeto](../README.md) · [migracao/](../migracao/README.md) · [analises/](../analises/README.md)

Nenhum destes scripts toca no serviço: não escrevem no `.env`, não alteram o daemon nem
o *prompt* do investigador. Leem os artefactos que o sistema já produziu (o *flight
recorder*, os CSV de janelas, o índice do Elasticsearch) e escrevem em `logs/`.

Estão agrupados **pelo propósito de quem os vai correr**, não pela tecnologia que usam.

---

## `auditoria/` — o sistema fez bem o que disse que fez?

Correm sobre execuções reais e respondem a perguntas de qualidade. Três dos quatro
funcionam **sem rótulos**, o que é o que os torna aplicáveis em produção.

| Script | Pergunta a que responde |
|---|---|
| `analisar_rca_debug.py` | O que aconteceu numa investigação concreta? Erros por tipo, dump individual, exportação para CSV |
| `analisar_qualidade_rca.py` | Os relatórios estão fundamentados? Ancoragem das referências na evidência, coerência veredicto↔causa-raiz↔severidade, citação da correlação, idioma |
| `analisar_metricas_llm.py` | Os números de desempenho do modelo são reais? Tokens/s pelos contadores nativos do Ollama, não por estimativa |
| `auditar_fp_rca.py` | Os "falsos positivos" são mesmo falsos? Confronta cada um com evidência dura no índice e **imprime sempre o controlo negativo do método** |

---

## `experiencias/` — as medições que sustentam a dissertação

Cada um produziu números que estão escritos na tese. **Não são descartáveis**: se um
resultado for contestado, é aqui que se refaz. Correm todos em CPU, exceto os dois de
treino.

| Script | O que mediu |
|---|---|
| `diagnostico_atalho.py` | O modelo decora palavras ou aprende comportamento? Deu os 98,1 % a prever o anfitrião e os 92,2 % de vocabulário inédito |
| `ablacao_canonicalizacao.py` | O atalho de ambiente foi removido ou apenas escondido? Os três níveis N0/N1/N2 |
| `controlo_trivial.py` | **O piso que qualquer modelo tem de bater** — a razão de compressão, sem treino nenhum |
| `teste_umaclasse.py` | Aprender só o benigno chega? A primeira medição da via de uma classe |
| `umaclasse_consolidado.py` | A mesma pergunta a sério: 4 representações × 4 detetores, com calibração sem rótulos |
| `auc_loo.py` | AUC contínua de qualquer ponto de controlo, sem `argmax`. Deu os 0,4984 / 0,6617 / 0,7779 |
| `train_loo_semruido.py` | Treino *leave-one-host-out* sem os anfitriões de rótulo ruidoso (GPU) |
| `train_loo_vocabnorm.py` | Treino com vocabulário normalizado (GPU). O `auc_loo.py` importa daqui a função de normalização |

---

## `modelo/` — preparar dados, treinar e avaliar

| Script | Para quê |
|---|---|
| `gerar_janelas_lmd.py` | Constrói as janelas de treino/teste a partir do dataset, por anfitrião e com fronteira temporal (sem fuga de dados). É importado pela `migracao/` para garantir formato idêntico |
| `retreinar_logllm_verificacao.py` | Repete o treino **sem destruir nada** — recusa-se a escrever em `resultados_lmd_final` e não toca na partição de teste |
| `avaliar_checkpoint.py` | Corre o `eval.py` contra qualquer ponto de controlo, sem o editar |

> ⚠️ **Nunca correr `app/LogLLM/train.py` diretamente.** O bloco principal reescreve os
> adaptadores de produção **e** o `test_lmd_split.csv` — o modelo e a partição de teste
> sobre a qual tudo foi medido. Usar os dois scripts acima.

---

## `operacao/` — manutenção e regressão

| Script | Quando se usa |
|---|---|
| `criar_politicas_seguranca.py` | Depois de recriar os contentores: repõe as políticas no Chroma e na base de dados (idempotente) e testa a identificação por semelhança |
| `testar_rca_mitigacao.py` | Sempre que se altera o *prompt* ou o esquema do investigador: janela sintética → investigação real → verificação automática |
| `diagnostico_ram_vram.py` | Quando algo está lento sem razão aparente: monitoriza RAM e VRAM **por processo** e deteta derrame para RAM partilhada e daemons duplicados |

---

## Notas de execução

- Ambiente: `C:/Users/jesus/.conda/envs/focus-gpu/python.exe` (não há `python` no PATH).
- Consola do Windows é cp1252 — se um script tiver acentos ou símbolos no `print`,
  correr com `PYTHONUTF8=1 PYTHONIOENCODING=utf-8`.
- Os caminhos são calculados a partir da localização do ficheiro, pelo que os scripts
  podem ser chamados de qualquer diretório. **Mover um script de pasta obriga a acertar
  esse cálculo** — foi o que aconteceu nesta arrumação.
- A adaptação a uma organização nova **não está aqui**: vive em `migracao/`, com o seu
  próprio README.
