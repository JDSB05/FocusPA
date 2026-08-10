# Migração para empresa nova — relatório do protótipo

[← migracao/](README.md) · [README do projeto](../README.md)  
*Exemplo de saída real da migração, gerado por `migrar.py`. Serve para ver o formato antes de correr.*

> Gerado em 2026-07-29 10:02 · 28 s · fonte: `C:\Users\jesus\AppData\Local\Temp\claude\C--Users-jesus-Documents-Focuspa\bd4c3213-03b8-4931-98d9-d97ecefc7e77\scratchpad\empresa_ficticia2`


## Fase 0 — ingestão

- ficheiros lidos: **4** · linhas: 183405
- eventos úteis: **182936** em 3 anfitriões
- janelas: **2678** (removidas 176 duplicadas)
- paridade com o janelamento de produção: **OK**
- rótulos externos presentes: sim (usados só para validar)

## Fase 1 — período de recolha limpa

| anfitrião | limpo | operacional | repertório de rotina | novidade mediana/janela | janelas sem novidade |
|---|---|---|---|---|---|
| LAPTOP-ROPR18AK | 744 | 497 | 539 | 0 | 497 |
| WIN-J23NIGGP1Q6.sysmon_set.local | 366 | 244 | 3122 | 6 | 45 |
| WINDOWS10EVAL.stefania.local | 496 | 331 | 16014 | 86 | 0 |

## Fase 2 — detetores de uma classe

| anfitrião | tipo | limiar | sinalizadas | concordância c/ piso (rho) | AUC detetor | AUC piso gzip | bate o piso? |
|---|---|---|---|---|---|---|---|
| LAPTOP-ROPR18AK | umaclasse | 0.4837 | 9.9% | +0.88 | — | — | — |
| WIN-J23NIGGP1Q6.sysmon_set.local | umaclasse | 0.4680 | 9.0% | +0.65 | 0.2156 ⚠️ só 4 janelas da classe menor | 0.8281 | **NÃO** |
| WINDOWS10EVAL.stefania.local | umaclasse | 0.4655 | 7.9% | +0.09 | 0.7030 | 0.9528 | **NÃO** |

> A coluna do piso só existe porque estes dados têm rótulos. Numa empresa real não existiria — e é por isso que o piso gzip, que não precisa de rótulos, é o controlo certo.

## Fase 3 — gates

- **G1 atalho de ambiente**: prever o anfitrião pelo texto = **99.9%** (acaso 33.3%) → **FALHA**
  - termos do atalho: `system`, `22`, `system32`, `dns`, `eventid`, `image`, `windows`, `target`, `exe`, `13`
  - sobreposição atalho/classe: 40%
- **G2 piso trivial**: AUC efetiva do gzip 0.510–0.897 (informativo)
- **G3 cobertura**: 0/3 máquinas em fallback → PASSA
- **G4 concordância detetor×piso**: {'LAPTOP-ROPR18AK': 0.879, 'WIN-J23NIGGP1Q6.sysmon_set.local': 0.647, 'WINDOWS10EVAL.stefania.local': 0.087} → **FALHA**
  - período limpo possivelmente contaminado nos anfitriões listados: `WINDOWS10EVAL.stefania.local`
  - **é o alarme mais importante deste relatório**: sem rótulos, é a única forma de saber que o detetor aprendeu o que não devia.

**Veredicto dos gates: FALHA — não treinar sobre este corpus**

## Fase 4 — fila de rotulagem

- janelas operacionais: 1072
- comportamentos distintos: 526
- **investigações a pedir ao RCA: 413** (A_candidato=58, B_fronteira=55, C_controlo=300)
- janelas cobertas por propagação do rótulo: 96
- **3.8 h de GPU** em vez de 9.7 h sem deduplicação (poupança 2.6×)

## Alarmes

- WIN-J23NIGGP1Q6.sysmon_set.local: 10 janelas do período limpo acima de 1,15×p95 — verificar se o período está mesmo limpo

## Próximo passo (não automatizado de propósito)

1. Parar o daemon (a GPU tem de estar livre — ver as armadilhas no README do projeto).
2. Correr o RCA sobre `fila/fila_rotulagem.csv` pela ordem de prioridade.
3. Aceitar como rótulo apenas os veredictos com `es_id` citado e assinatura dura confirmada por pivot.
4. Propagar o rótulo do representante às janelas do mesmo grupo.
5. Treinar o LoRA e correr os gates finais ("o que ainda não está implementado" no `migracao/README.md`).