"""
fila.py — FASE 4: a fila de rotulagem (onde se poupa a GPU)
============================================================

O QUE FAZ
---------
Transforma dezenas de milhares de janelas operacionais em ~10³ investigações a pedir ao
RCA, sem perder cobertura.

AS TRÊS REDUÇÕES, POR ORDEM DE IMPACTO
---------------------------------------
1. **Deduplicação por comportamento.** Janelas com a mesma assinatura semântica são o
   mesmo comportamento repetido: investiga-se UMA e o rótulo propaga-se ao grupo.
   É a maior poupança de longe — o anfitrião de referência do LMD tem 16 407 janelas e
   apenas 73 cadeias de evento distintas.
2. **Amostragem por incerteza.** Uma janela muito acima do limiar não ensina nada ao
   modelo (já se sabe o que é); a que está em cima do limiar é a que decide a fronteira.
3. **Estrato de controlo.** Uma amostra aleatória ABAIXO do limiar, para estimar quantos
   ataques o 1.º estágio deixou passar. Sem isto, os falsos negativos entram no treino
   rotulados como normais e envenenam o modelo — e ninguém dá por isso.

OS TRÊS ESTRATOS DA FILA
-------------------------
  A  candidatos     — representante de cada grupo sinalizado (score > limiar)
  B  fronteira      — representante de cada grupo na banda de incerteza
  C  controlo       — amostra aleatória abaixo do limiar (mede os falsos negativos)

PORQUE NÃO SE RESOLVE POR PALAVRAS-CHAVE
-----------------------------------------
Foi testado neste projeto por duas vias e falhou nas duas: a Random Forest sobre TF-IDF
memoriza o inventário (`splunk`, `appdata`, `lsass` no topo das features) e colapsa em
máquina nova (FPR 64 %); e a 1.ª iteração zero-shot deu 15,6 % de precisão. Um token
isolado não é normal nem anómalo — o que dá 99,7 % de precisão corrigida ao RCA é a
correlação entre eventos, não o vocabulário.
"""

import numpy as np
import pandas as pd

BANDA_INCERTEZA = (0.80, 0.98)   # percentis do score, dentro do período operacional
N_CONTROLO = 300                 # janelas abaixo do limiar, para estimar os FN
RITMO_RCA_HORA = 110             # investigações/hora medidas (739 em 6h45)
MAX_AMOSTRAS_ROTINA = 10         # investigações no balde "sem novidade" (não propagam)
N_AUDITORIA_LIMPO = 12           # janelas do PERÍODO LIMPO a auditar, por anfitrião


def _grupo_por_novidade(sig_eventos, rotina):
    """Chave de agrupamento = o que a janela tem de NOVO face à rotina da máquina.

    Agrupar pelo conteúdo integral da janela não poupa nada: com 50 % de sobreposição
    entre janelas consecutivas, quase todas têm um conjunto de eventos diferente
    (medido no primeiro ensaio: fator de poupança 1,0×). O que se repete — e o que
    decide se há alguma coisa nova para investigar — é a parte nova.
    """
    import hashlib
    novos = sorted(set(str(sig_eventos).split()) - rotina)
    if not novos:
        return "rotina"
    return hashlib.md5("|".join(novos).encode("utf-8")).hexdigest()[:16]


def construir(df, detetores, rotina, n_controlo=N_CONTROLO, semente=0):
    """Devolve (fila, estatísticas). A fila é o que o RCA vai investigar."""
    rng = np.random.default_rng(semente)
    operacional = df[df["periodo"] == "operacional"].copy()
    if not len(operacional):
        return pd.DataFrame(), {"erro": "nenhuma janela operacional"}

    operacional["grupo"] = [
        _grupo_por_novidade(s, rotina.get(h, set()))
        for s, h in zip(operacional["sig_eventos"], operacional["Computer"])]

    linhas = []
    for host, g in operacional.groupby("Computer"):
        limiar = detetores[host].limiar
        scores = g["score"].values
        p_lo, p_hi = (np.percentile(scores, BANDA_INCERTEZA[0] * 100),
                      np.percentile(scores, BANDA_INCERTEZA[1] * 100))

        # representante de cada grupo = a janela de score mais alto do grupo,
        # porque é a que dá ao RCA a melhor hipótese de ver o comportamento inteiro
        for grupo, gg in g.groupby("grupo"):
            # "rotina" NÃO é um comportamento — é o balde das janelas sem nada de novo,
            # e é heterogéneo. Propagar-lhe o veredicto de um representante rotularia
            # centenas de janelas diferentes com uma única investigação. Por isso:
            # várias amostras, e nenhuma propagação.
            if grupo == "rotina":
                candidatas = gg[gg["score"] > limiar].nlargest(MAX_AMOSTRAS_ROTINA, "score")
                for _, r in candidatas.iterrows():
                    linhas.append({
                        "anfitriao": host, "grupo": grupo, "propagar": False,
                        "n_janelas_grupo": 1, "score": float(r["score"]),
                        "limiar": float(limiar), "estrato": "A_candidato",
                        "ts_inicio": r["ts_inicio"], "ts_fim": r["ts_fim"],
                        "indice_janela": int(r.name), "Label_externo": int(r["Label"]),
                    })
                continue

            rep = gg.loc[gg["score"].idxmax()]
            if rep["score"] > limiar:
                estrato = "A_candidato"
            elif p_lo <= rep["score"] <= p_hi:
                estrato = "B_fronteira"
            else:
                continue
            linhas.append({
                "anfitriao": host, "grupo": grupo, "propagar": True,
                "n_janelas_grupo": len(gg), "score": float(rep["score"]),
                "limiar": float(limiar), "estrato": estrato,
                "ts_inicio": rep["ts_inicio"], "ts_fim": rep["ts_fim"],
                "indice_janela": int(rep.name),
                "Label_externo": int(rep["Label"]),
            })

        # estrato C: controlo aleatório abaixo do limiar
        abaixo = g[g["score"] <= limiar]
        if len(abaixo):
            n = min(len(abaixo), max(10, n_controlo // max(operacional["Computer"].nunique(), 1)))
            for idx in rng.choice(abaixo.index, n, replace=False):
                r = abaixo.loc[idx]
                linhas.append({
                    "anfitriao": host, "grupo": r["grupo"], "propagar": False,
                    "n_janelas_grupo": 1, "score": float(r["score"]),
                    "limiar": float(limiar), "estrato": "C_controlo",
                    "ts_inicio": r["ts_inicio"], "ts_fim": r["ts_fim"],
                    "indice_janela": int(idx), "Label_externo": int(r["Label"]),
                })

    # --- estrato D: AUDITORIA DO PERÍODO LIMPO -----------------------------
    # Todo o método assume que o período de recolha inicial é maioritariamente rotina.
    # Se uma máquina esteve comprometida durante essa recolha, o detetor aprende o
    # ataque como normal e o corpus fica envenenado — e nenhuma estatística do texto
    # dá por isso (medido: o gate G4 apanhou um anfitrião contaminado mas não o outro).
    # A única forma de verificar SEM rótulos é mandar o RCA investigar uma amostra do
    # próprio período limpo. Se ele confirmar ataques com evidência dura, a suposição
    # está errada para aquela máquina e o corpus não deve usá-la como fonte de normais.
    limpo = df[df["periodo"] == "limpo"]
    for host, g in limpo.groupby("Computer"):
        n = min(len(g), N_AUDITORIA_LIMPO)
        for idx in rng.choice(g.index, n, replace=False):
            r = g.loc[idx]
            linhas.append({
                "anfitriao": host, "grupo": r["assinatura_janela"], "propagar": False,
                "n_janelas_grupo": 1, "score": float("nan"),
                "limiar": float(detetores[host].limiar), "estrato": "D_auditoria_limpo",
                "ts_inicio": r["ts_inicio"], "ts_fim": r["ts_fim"],
                "indice_janela": int(idx), "Label_externo": int(r["Label"]),
            })

    fila = pd.DataFrame(linhas)
    if not len(fila):
        return fila, {"erro": "fila vazia"}

    # prioridade: candidatos primeiro, e dentro de cada estrato os grupos que
    # representam mais janelas (mais rótulos por investigação)
    # a auditoria do período limpo vem primeiro: se ela falhar, o resto do trabalho
    # assenta numa suposição errada e não vale a pena gastar GPU no resto
    ordem = {"D_auditoria_limpo": 0, "A_candidato": 1, "B_fronteira": 2, "C_controlo": 3}
    fila["prioridade"] = fila["estrato"].map(ordem)
    fila = fila.sort_values(["prioridade", "n_janelas_grupo", "score"],
                            ascending=[True, False, False]).reset_index(drop=True)

    n_op = len(operacional)
    # só conta como coberta a janela que herda o rótulo de um representante do MESMO
    # comportamento; o balde "rotina" e o controlo não propagam nada
    cobertas = int(fila[fila["propagar"]]["n_janelas_grupo"].sum())
    stats = {
        "janelas_operacionais": n_op,
        "grupos_distintos": int(operacional["grupo"].nunique()),
        "janelas_sem_novidade": int((operacional["grupo"] == "rotina").sum()),
        "investigacoes": len(fila),
        "por_estrato": fila["estrato"].value_counts().to_dict(),
        "janelas_cobertas_por_propagacao": cobertas,
        "fator_poupanca": round(n_op / max(len(fila), 1), 1),
        "horas_rca_estimadas": round(len(fila) / RITMO_RCA_HORA, 1),
        "horas_rca_sem_deduplicacao": round(n_op / RITMO_RCA_HORA, 1),
    }

    print(f"   janelas operacionais      : {n_op}")
    print(f"   grupos de novidade        : {stats['grupos_distintos']} "
          f"({stats['janelas_sem_novidade']} janelas sem nada de novo)")
    print(f"   investigações a pedir     : {len(fila)}  "
          f"({', '.join(f'{k}={v}' for k, v in sorted(stats['por_estrato'].items()))})")
    print(f"   poupança                  : {stats['fator_poupanca']}× "
          f"({stats['horas_rca_estimadas']} h de RCA em vez de "
          f"{stats['horas_rca_sem_deduplicacao']} h)")
    return fila, stats
