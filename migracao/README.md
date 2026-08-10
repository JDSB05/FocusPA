# migracao/ — adaptação do Focuspa a uma empresa nova

## A ideia em três linhas

O detetor (LogLLM) precisa de janelas rotuladas para treinar. Numa empresa não há
rótulos, e não se podem executar ataques para os obter. **A solução é usar o investigador
(RCA) como rotulador**: ele emite veredictos fundamentados sem precisar de treino, e um
filtro de evidência só aceita como rótulo o que estiver sustentado. Mede-se **98,8 % de
concordância com a verdade, sem uma única anotação humana**.

O que se entrega no fim é um adaptador LoRA **treinado por cima do treino do LMD** —
readaptado, não de raiz: com 180 janelas, partir do LMD dá AUC 0,81 e treinar de raiz dá
0,4554, que é o acaso.

> **Resultados medidos**: [analises/resultado_optc.md](../analises/resultado_optc.md)
> (DARPA OpTC), [analises/resultado_ciclo_migracao.md](../analises/resultado_ciclo_migracao.md)
> (LMD) e [analises/artefacto_comprimento_optc.md](../analises/artefacto_comprimento_optc.md)
> (o artefacto de comprimento e a correção da avaliação). Antes de apontar isto a um
> conjunto novo, ver [analises/requisitos_dataset.md](../analises/requisitos_dataset.md).
>
> Quatro lições que valem para qualquer domínio novo:
> **(1)** as 22 assinaturas de `assinaturas.py` **não são portáveis** — validar a
> taxa-base de cada uma no domínio de destino, com `texto_dos_eventos()` sobre os logs do
> Elasticsearch (nunca sobre a coluna `Content`), e excluir as que disparam em rotina via
> `ASSINATURAS_EXCLUIR`;
> **(2)** a direção do sinal do detetor **pode estar invertida** (medido no OpTC), pelo
> que a fila amostra os dois extremos da pontuação;
> **(3)** o texto de cada evento é **limitado a 150 caracteres** (`LIMITE_EVENTO`) — sem
> isso, no OpTC o simples número de caracteres separava ataque de benigno com AUC 0,975 e
> qualquer modelo estava a competir com uma régua;
> **(4)** o piso trivial é o **máximo** sobre as estatísticas triviais, não o gzip
> sozinho, e a avaliação inclui obrigatoriamente a versão **emparelhada por comprimento**.

[← README do projeto](../README.md) · [scripts/](../scripts/README.md) · [analises/](../analises/README.md) · [resultados medidos](../analises/resultado_ciclo_migracao.md)

Aponta-se para a pasta com os logs da empresa e o resto é automático, do primeiro
evento ao detetor avaliado.

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/migrar_tudo.py --logs "D:/logs_empresa" --empresa acme
```

Antes de gastar GPU, convém ver o que os gates dizem — corre em ~30 s e não toca na
placa gráfica:

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/migrar_tudo.py --logs "D:/logs_empresa" --empresa acme --so-gates
```

Se preferires correr só as fases locais (sem indexação, investigador nem treino):

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/migrar.py --logs "D:/logs_empresa" --saida saida_migracao
```

## Os gates decidem, não se limitam a falhar

Um gate que só devolve "reprovado" obriga a intervir a cada tropeço e tenta o operador
a desligá-lo; um que só avisa não serve de nada, porque o processo continua e treina-se
sobre lixo. Aqui cada gate tem uma **remediação declarada** e explica sempre o que
decidiu:

| Severidade | O que acontece | Exemplo |
|---|---|---|
| **ok** | prossegue | todas as máquinas têm detetor próprio |
| **aviso** | prossegue; afeta a interpretação, não a validade | atalho de ambiente a 87 % → a AUC agregada deixa de ser reportável |
| **corrig** | falhou, há correção segura, é aplicada e registada | máquina sem linha de base → passa a usar o piso trivial |
| **PARA** | treinar produziria um modelo sem significado | nenhuma máquina com as duas classes |

Os bloqueios que existem, e porquê cada um:

- **Cobertura dos detetores** — se a maioria das máquinas não tem normal aprendido, a
  fila de investigação é escolhida quase às cegas.
- **Orçamento de investigação** — traduz a fila em horas de GPU *antes* de as gastar,
  ao ritmo medido de 110 investigações/hora.
- **Dimensão do corpus** — abaixo de 8 positivos ou 30 negativos o modelo memoriza.
- **Duas classes por máquina** — é o gate central. Se os positivos vierem de umas
  máquinas e os negativos de outras, o modelo aprende a distinguir *máquinas* e o
  resultado **parece bom**: foi exatamente o que aconteceu no primeiro ensaio
  (AUC agregada 0,9021, mas 0,33 e 0,57 dentro de cada máquina).

Nenhuma condição que invalide o resultado é contornável por omissão. O `--forcar`
existe para experimentação e fica escrito no relatório que foi usado.

O relatório sai em `<saida>/relatorios/migracao.md`, com a tabela de decisões e as fases
concluídas. O processo é **retomável**: uma interrupção na rotulagem — a fase longa —
recomeça na investigação seguinte, não no início.

Formatos aceites na pasta de logs (recursivo): `.csv`, `.json`, `.jsonl`, `.ndjson`.
Os nomes das colunas são detetados sozinhos — `Computer`, `host.name` e
`winlog.computer_name` são reconhecidos como a mesma coisa. EVTX **não** é suportado:
converter primeiro com o collector (Winlogbeat/Splunk UF).

## O que corre

| Fase | Módulo | O que faz |
|---|---|---|
| 0 | `ingestao.py` | logs em bruto → janelas de 128 eventos por máquina, no formato do projeto |
| 1 | `perfil.py` | corte temporal limpo/operacional + repertório de rotina por máquina |
| 2 | `detetor.py` | um detetor de uma classe por máquina, calibrado **sem rótulos** |
| 3 | `gates.py` | 4 travões que impedem gastar GPU sobre um corpus que não presta |
| 4 | `fila.py` | reduz as janelas operacionais às investigações que valem a pena |

Saída (na pasta `--saida`): `janelas/`, `perfis/`, `detetores/`, `fila/`, `gates.json` e
`relatorios/relatorio.md` — este último é o que se lê.

## Decisões que interessa conhecer

- **Formato garantido por importação, não por cópia.** A serialização de eventos, o
  janelamento e a assinatura semântica vêm de `gerar_janelas_lmd.py` e
  `soc_investigator.py`. A fase 0 verifica a paridade e falha em voz alta se divergir.
- **Representação do detetor: n-gramas de carateres 3–5.** Resolve o problema que mata
  a transferência (92,2 % de vocabulário inédito numa máquina nova) e foi a melhor
  medida em 2026-07-28 (AUC 0,9361 vs 0,9171 do TF-IDF de palavras).
- **O limiar sai de um terço reservado do período limpo.** Calibrar no conjunto que se
  vai avaliar dá especificidade 100 % e sensibilidade 28 % — artefacto medido.
- **A deduplicação é por NOVIDADE, não por janela.** Agrupar por conteúdo integral não
  poupava nada (fator 1,0× no primeiro ensaio) porque janelas consecutivas se sobrepõem
  50 %. Agrupar pelo que é novo face à rotina da máquina dá 2,7×.
- **G4 é o gate mais importante.** Sem rótulos não há AUC; mas se o detetor ordenar as
  janelas ao contrário do piso gzip, aprendeu a coisa errada — quase sempre porque o
  período tido por limpo tinha ataques lá dentro. No ensaio, apanhou exatamente a
  máquina em que isso acontecia (rho +0,09 contra +0,88 da máquina saudável).

## Fases 5–8 (precisam de GPU exclusiva)

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/indexar.py --logs "D:/logs_empresa" --indice empresa-x-logs-raw
```

```bash
MCP_PORT=9401 ELASTICSEARCH_INDEX=empresa-x-logs-raw C:/Users/jesus/.conda/envs/focus-gpu/python.exe mcp_server.py
```

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/rotular_rca.py --saida saida_migracao --indice empresa-x-logs-raw --mcp-url http://localhost:9401/mcp
```

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/corpus.py --saida saida_migracao
```

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/treinar_lora.py --corpus saida_migracao/corpus/treino.csv --saida app/windows_dataset/resultados_empresa_x --base lmd
```

```bash
C:/Users/jesus/.conda/envs/focus-gpu/python.exe migracao/avaliar.py --saida saida_migracao --modelos empresa_x=app/windows_dataset/resultados_empresa_x --avaliar-tudo
```

| Fase | Módulo | O que faz |
|---|---|---|
| 0.5 | `indexar.py` | logs da empresa → índice ES **dela** (o RCA tem de pivotar nos dados da empresa, nunca nos do LMD) |
| 5 | `rotular_rca.py` | RCA investiga a fila; veredicto vira rótulo **só com evidência dura** |
| 6 | `corpus.py` | rótulos fortes + propagação por comportamento + negativos do período limpo |
| 7 | `treinar_lora.py` | reutiliza o `executar_treino` do projeto, com o sampler adaptado a corpus pequeno |
| 8 | `avaliar.py` | AUC contra a verdade e contra o rótulo automático, sempre com os controlos ao lado |

### O filtro de evidência (a parte que mais interessa)

Não se aceita um veredicto só porque o modelo o produziu. **Rótulo de ataque exige
assinatura dura ATT&CK no bloco de eventos** (22 assinaturas: as 10 do
`auditar_fp_rca.py` mais 12 genéricas — WinRM, WMI exec, comsvcs MiniDump, certutil,
bitsadmin, vssadmin, schtasks remoto, ntds.dit, rundll32 ordinal, regsvr32 scrobj,
powershell oculto). **Rótulo normal exige que o modelo tenha mesmo pivotado.** Tudo o
resto fica `incerto` e não entra no treino.

Isto foi endurecido depois de medir: a primeira versão aceitava "o modelo citou um
`es_id`" como prova e rotulou de ataque uma janela de 128 eventos benignos.

**A abstenção é o que torna isto defensável.** A objeção óbvia a rotular com um modelo é
que o erro dele se propaga para o detetor. Mas o rotulador **não é obrigado a responder**:
um filtro que rejeita o que não está sustentado converte erro em silêncio, e silêncio não
contamina o treino. Medido em 1 531 janelas submetidas:

| | valor |
|---|---|
| rótulos emitidos (cobertura) | 960 (62,7 %) |
| abstenções | 571 (37,3 %) |
| precisão dos rótulos de ataque | 93,8 % |
| **falsos negativos** | **0** |
| **exatidão global** | **95,2 %** |
| concordância no corpus efetivamente construído | **98,8 % (treino) / 98,4 % (teste)** |

Os erros são todos falsos positivos, e isso é por desenho: o rótulo de ataque exige
assinatura dura, o de normalidade exige só que o modelo tenha pesquisado. **A regra
assimétrica produz erros assimétricos, e na direção certa** — um exemplo de ataque mal
rotulado é chato; um ataque rotulado como rotina ensina o detetor a tolerá-lo.

Custo da abstenção: perdem-se 78 ataques reais para o treino. É deliberado — forçar um
rótulo em cada janela recuperava-os ao preço de meter no conjunto exatamente os casos em
que a evidência era ambígua.

### A avaliação final — o que decide se o detetor se adota

O `avaliar.py` compara o adaptador treinado com **dois controlos que não têm treino
nenhum**, e é essa comparação que decide, não o valor absoluto da AUC.

**Piso trivial = máximo sobre as estatísticas triviais** (razão de compressão, número de
caracteres, fração de eventos distintos), na forma efetiva `max(auc, 1-auc)`. Usava-se só
o gzip; medido no OpTC, o gzip dava 0,9069 e o número de caracteres 0,9893 — **o controlo
estava a ser escolhido à partida e era o mais fraco**, o que aprova modelos que não
deviam passar.

**Avaliação emparelhada por comprimento**, obrigatória. Constrói-se um subconjunto em que
as duas classes têm a mesma distribuição de comprimento; o que sobrar de separação já não
pode ser comprimento. Sem isto não se distingue deteção de contagem de caracteres. Se não
houver pares suficientes, isso é ele próprio o resultado: a tarefa era trivial.

**Sempre dentro de cada máquina, nunca no agregado** — com prevalências diferentes por
máquina, o agregado mede em boa parte a capacidade de distinguir máquinas (medido: 0,9021
agregado com 0,33 e 0,57 dentro de cada uma).

Referência do que é um bom resultado, na corrida do OpTC com tudo isto aplicado:

| | modelo | piso | vitórias |
|---|---|---|---|
| emparelhado por comprimento | 0,8384 | 0,5819 | 5/5 |
| fluxo completo | 0,8525 | 0,8117 | 3/5 |

### O estrato D — auditoria do período limpo

Todo o método assume que o período de recolha inicial é maioritariamente rotina. Se uma
máquina esteve comprometida durante essa recolha, o detetor aprende o ataque como normal
e o corpus fica envenenado. **Nenhuma estatística do texto dá por isso** — medido: o gate
G4 apanhou um anfitrião contaminado e não apanhou o outro. Por isso a fila inclui uma
amostra do próprio período limpo: se o RCA confirmar ataques com evidência dura nessas
janelas, a suposição está errada para aquela máquina e o corpus deixa de a usar como
fonte de normais.

## Se os resultados não chegarem — por esta ordem

1. **Ver o relatório antes de culpar o modelo.** Gates FALHA, concordância baixa dos
   rótulos e rho negativo no G4 apontam para o corpus, não para o treino.
2. **Período limpo contaminado** (o caso mais comum): alargar a recolha antes de ligar
   seja o que for, ou excluir as máquinas afetadas do corpus. O estrato D diz quais.
3. **Poucos positivos**: correr mais fila (A e B primeiro), e comparar a variante
   `--rotulo rotulo_fraco` com a estrita — as duas ficam gravadas por janela.
4. **Modelo não bate o piso gzip**: não adotar. Fica o detetor de uma classe, que não
   precisa de rótulos nenhuns e já dá AUC utilizável.
5. **Sem ataques na recolha**: gerar em VM (SOCBED/Atomic Red Team) e importar. Nunca na
   infraestrutura da organização.

Ver "o que ainda não está implementado", no fim deste ficheiro.

## Ensaio feito (2026-07-29)

Empresa fictícia construída a partir do LMD em bruto: 3 máquinas, 183 405 eventos, em
4 ficheiros — 3 CSV com nomes de coluna Sysmon e 1 JSONL com nomes estilo Elastic/Beats,
para exercitar a deteção automática de colunas. Resultado em `exemplo_relatorio.md`.

---

## O que ainda não está implementado

O orquestrador cobre as fases 0 a 5 do desenho original. Ficam por fazer três, que
exigem decisões que o código não deve tomar sozinho:

- **Positivos gerados em laboratório.** Se a recolha da organização não tiver ataques
  suficientes (o caso normal numa empresa saudável), a classe de ataque tem de vir de
  emulação controlada numa máquina virtual — SOCBED ou Atomic Red Team, com o mesmo
  perfil de software da organização. **Nunca na infraestrutura de produção.** O rótulo
  vem do plano de execução, não de anotação humana. As janelas assim geradas entram no
  treino mas **nunca na avaliação**, senão os resultados ficam inflacionados.
- **Modo de observação.** Antes de encaminhar alertas para quem está de serviço, o
  sistema deve correr um período a produzir relatórios sem alertar. É o que estabelece a
  prevalência real de anomalias naquele ambiente e calibra a expectativa de precisão —
  que depende criticamente dessa prevalência e não se pode estimar em laboratório.
- **Re-treino periódico.** Em produção o investigador continua a produzir veredictos, e
  o campo `false_positive`/`fp_source='rca'` da base de dados já os acumula. De tempos
  a tempos, repetir as fases 4 a 7 com esses dados dá um corpus melhor do que o inicial.

Variáveis de configuração previstas para estas fases, ainda não usadas: prefixo
`MIGRA_*` no `.env` (limiares da recolha limpa, dimensão dos estratos, orçamento).
