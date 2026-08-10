"""
teste_umaclasse.py — aprender só o benigno chega?
=================================================

PERGUNTA
--------
Em vez de aprender "isto é ataque" (supervisionado, que exige rótulos de ataque e
sofre do ruído e do atalho já medidos), aprender "isto é o normal DESTA máquina" e
sinalizar tudo o que se afaste. Funciona?

O QUE ISTO TESTA E O QUE NÃO TESTA
----------------------------------
Não treina o LogLLM. Usa uma representação simples do texto (TF-IDF) e um detetor de
uma classe, para responder à pergunta ANTERIOR ao modelo: **existe sinal suficiente no
texto para separar ataque de benigno sabendo apenas o que é benigno?** Se nem assim
houver separação, nenhuma arquitetura o resolve. Se houver, justifica-se investir num
modelo de uma classe.

OS DOIS CENÁRIOS, QUE SÃO MUITO DIFERENTES
------------------------------------------
  A) TRANSFERIDO — aprende o normal de OUTRAS máquinas e é aplicado à máquina nova.
     É o cenário do leave-one-host-out.
  B) PRÓPRIO     — aprende o normal DA PRÓPRIA máquina onde vai correr.
     É o cenário da recolha passiva numa organização.

A hipótese é que (A) falha pela mesma razão que o supervisionado falha (o normal de
cada máquina é diferente) e que (B) funciona, porque não há transferência nenhuma.

Uso:  python scripts/experiencias/teste_umaclasse.py
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
TREINO = RAIZ / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
TESTE = RAIZ / "app" / "windows_dataset" / "test_lmd_split.csv"
HOST = "WINDOWS10EVAL.stefania.local"


def auc(y, s):
    """Probabilidade de uma janela de ataque pontuar acima de uma benigna."""
    pos, neg = s[y == 1], s[y == 0]
    if not len(pos) or not len(neg):
        return float("nan")
    ordem = np.argsort(s, kind="mergesort")
    r = np.empty(len(s), float)
    r[ordem] = np.arange(1, len(s) + 1)
    return (r[y == 1].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def avaliar(nome, treino_txt, teste_txt, y_teste):
    """Ajusta um detetor de uma classe SÓ com benigno e pontua o conjunto de teste."""
    vec = TfidfVectorizer(max_features=3000, lowercase=True)
    Xtr = vec.fit_transform(treino_txt)
    Xte = vec.transform(teste_txt)
    modelo = IsolationForest(n_estimators=300, random_state=0, contamination="auto")
    modelo.fit(Xtr.toarray())
    # score_samples: mais alto = mais normal. Invertido para "mais alto = mais anómalo".
    s = -modelo.score_samples(Xte.toarray())
    a = auc(y_teste, s)
    print(f"   {nome:<46} AUC = {a:.4f}   (n_treino={Xtr.shape[0]})")
    return a, s


def main():
    tr = pd.read_csv(TREINO, usecols=["Content", "Label", "Computer"])
    te = pd.read_csv(TESTE, usecols=["Content", "Label", "Computer"])

    te_h = te[te["Computer"] == HOST].reset_index(drop=True)
    y = te_h["Label"].values.astype(int)
    print("=" * 74)
    print(" DETEÇÃO DE UMA CLASSE — aprender só o benigno")
    print("=" * 74)
    print(f"   avaliação: {HOST} — {(y==0).sum()} benignas / {(y==1).sum()} ataque\n")

    # --- A) transferido: normal de OUTRAS máquinas
    outros = tr[(tr["Computer"] != HOST) & (tr["Label"] == 0)]
    print(" A) TRANSFERIDO — normal aprendido noutras máquinas")
    a_transf, _ = avaliar("normal de LAPTOP + WIN-J23 (sem o host alvo)",
                          outros["Content"].astype(str).head(3000), te_h["Content"].astype(str), y)

    # --- B) próprio: normal da PRÓPRIA máquina
    proprio = tr[(tr["Computer"] == HOST) & (tr["Label"] == 0)]
    print(f"\n B) PRÓPRIO — normal aprendido no mesmo host ({len(proprio)} janelas benignas)")
    if len(proprio) < 20:
        print("   [aviso] poucas janelas benignas deste host no treino; resultado indicativo")
    a_prop, _ = avaliar("normal do próprio WINDOWS10EVAL", proprio["Content"].astype(str),
                        te_h["Content"].astype(str), y)

    print("\n" + "=" * 74)
    print(" LEITURA")
    print("=" * 74)
    print(f"   transferido : {a_transf:.4f}")
    print(f"   próprio     : {a_prop:.4f}")
    print()
    ref = {"LOO supervisionado": 0.4984, "LOO sem ruído": 0.6617, "produção (host visto)": 0.7779}
    print("   para comparar (LogLLM, mesmas 165 janelas):")
    for k, v in ref.items():
        print(f"      {k:<26} {v:.4f}")
    print()
    if a_prop > a_transf + 0.05:
        print("   >> Aprender o normal DA PRÓPRIA máquina é melhor do que transferir o")
        print("      normal de outras. Confirma que o obstáculo é a diferença entre")
        print("      máquinas, e que a via de uma classe só faz sentido treinada no")
        print("      ambiente onde vai correr — que é o que a recolha passiva permite.")
    elif a_prop > 0.7:
        print("   >> Há sinal utilizável com uma só classe.")
    else:
        print("   >> Sem sinal utilizável: o texto sozinho não separa ataque de benigno")
        print("      nesta representação, mesmo conhecendo o normal.")
    print("=" * 74)


if __name__ == "__main__":
    main()
