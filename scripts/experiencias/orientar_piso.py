# -*- coding: utf-8 -*-
"""Passo 1 de 3 — orientar o sinal trivial SEM verdade, usando so os rotulos do RCA.

PORQUE ISTO E O PROBLEMA CENTRAL
--------------------------------
No OpTC o sinal de compressao esta INVERTIDO: as janelas de ataque comprimem melhor
que as benignas, porque o canal de comando do atacante e repetitivo e a utilizacao de
um posto de trabalho e variada. A AUC efetiva max(auc, 1-auc) resolve isso ao REPORTAR,
mas usa os rotulos verdadeiros para escolher o sinal -- em producao isso nao existe.

Se quisermos USAR a compressao dentro do detetor (e nao so como controlo), temos de
saber a direcao sem verdade. A hipotese testada aqui: os rotulos automaticos que o RCA
ja produz para construir o corpus chegam para fixar a direcao.

Se chegar, a compressao deixa de ser apenas um controlo que reprova o modelo e passa a
ser um sinal utilizavel, orientado por um mecanismo que existe em producao.
"""
import gzip
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

sys.stdout.reconfigure(encoding="utf-8")

CORPUS = Path(r"C:\Users\jesus\Documents\Focuspa\analises\migracao_optc_20260731\corpus\treino_v2.csv")


def razao_gzip(textos):
    return np.array([len(gzip.compress(t.encode())) / max(len(t), 1)
                     for t in textos.fillna("")])


def main():
    df = pd.read_csv(CORPUS)
    df = df[df.Label.isin([0, 1])].copy()
    print(f"corpus de treino: {len(df)} janelas | "
          f"ataque (rotulo RCA) {int(df.Label.sum())}")

    df["gz"] = razao_gzip(df.Content)
    df["nchar"] = df.Content.fillna("").str.len()

    print("\n--- direcao decidida SO com os rotulos automaticos do RCA ---")
    print(f"{'sinal':<12}{'AUC vs rotulo RCA':>20}{'direcao':>12}")
    direcoes = {}
    for nome, col in [("gzip", "gz"), ("n_chars", "nchar")]:
        a = roc_auc_score(df.Label, df[col])
        sinal = 1 if a >= 0.5 else -1
        direcoes[nome] = sinal
        print(f"{nome:<12}{a:>20.4f}{('crescente' if sinal > 0 else 'decrescente'):>12}")

    print("\n--- controlo: a mesma decisao tomada com a VERDADE ---")
    print("(so para verificar se o atalho de orientacao acerta; nao entra na decisao)")
    if "Label_verdade" in df.columns:
        v = df[df.Label_verdade.isin([0, 1])]
        for nome, col in [("gzip", "gz"), ("n_chars", "nchar")]:
            a = roc_auc_score(v.Label_verdade, v[col])
            sinal = 1 if a >= 0.5 else -1
            igual = "IGUAL" if sinal == direcoes[nome] else "DIFERENTE"
            print(f"{nome:<12}{a:>20.4f}{('crescente' if sinal > 0 else 'decrescente'):>12}"
                  f"   -> {igual}")

    print("\n--- a direcao e estavel entre maquinas? ---")
    print("(se variasse por maquina, uma direcao global nao serviria)")
    print(f"{'maquina':<10}{'n':>7}{'atq':>6}{'AUC gzip (RCA)':>17}{'direcao':>12}")
    for h, g in df.groupby("Computer"):
        if g.Label.nunique() < 2 or len(g) < 30:
            continue
        a = roc_auc_score(g.Label, g.gz)
        print(f"  {h[9:13]:<8}{len(g):>7}{int(g.Label.sum()):>6}{a:>17.4f}"
              f"{('crescente' if a >= 0.5 else 'decrescente'):>12}")

    saida = CORPUS.parent.parent / "direcoes_sinais.json"
    pd.Series(direcoes).to_json(saida)
    print(f"\ndirecoes guardadas em {saida}")


if __name__ == "__main__":
    main()
