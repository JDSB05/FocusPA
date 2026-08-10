# -*- coding: utf-8 -*-
"""E viavel? O detetor treinado na empresa, traduzido em consequencias operacionais.

A AUC nao responde a "e viavel". O que responde e a conjugacao de tres coisas:
  - a que sensibilidade se quer operar (quantos ataques nao se querem perder)
  - a precisao que isso implica A PREVALENCIA REAL (nao a da amostra de avaliacao)
  - o numero de investigacoes por dia que isso gera, contra a capacidade instalada

A amostra de avaliacao esta equilibrada por classe (500 por classe e por maquina), o que
NAO e a prevalencia real. Reponderar e obrigatorio: a precisao a prevalencia p obtem-se
de P = TPR*p / (TPR*p + FPR*(1-p)). Ignorar isto e o erro classico que faz um detetor
parecer utilizavel em papel e afogar o analista em producao.

Capacidade: 1 processo de investigacao a 26,1 s por janela = 3 310 investigacoes/dia.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.stdout.reconfigure(encoding="utf-8")
DIR = Path(r"C:\Users\jesus\Documents\Focuspa\analises\migracao_optc_20260731")

PREVALENCIA = 0.044          # 1 499 ataques em 34 093 janelas operacionais
JANELAS_DIA = 34_093         # as janelas operacionais do ambiente (7 maquinas)
CAPACIDADE_DIA = 3_310       # 1 processo a 26,1 s/investigacao
RECALLS = [0.50, 0.70, 0.80, 0.90, 0.95]


def curva(y, s):
    """(tpr, fpr) ordenados por limiar decrescente."""
    o = np.argsort(-s)
    y = np.asarray(y)[o]
    tp = np.cumsum(y == 1)
    fp = np.cumsum(y == 0)
    return tp / max((y == 1).sum(), 1), fp / max((y == 0).sum(), 1)


def main():
    am = pd.read_csv(DIR / "avaliacao_cap150.csv")
    print(f"amostra: {len(am)} janelas | prevalencia real assumida: "
          f"{PREVALENCIA*100:.1f} %")
    print(f"volume: {JANELAS_DIA:,} janelas/dia | capacidade: "
          f"{CAPACIDADE_DIA:,} investigacoes/dia (1 processo)\n".replace(",", " "))

    # ---- por anfitriao ----
    print("PRECISAO E CARGA A PREVALENCIA REAL, por anfitriao")
    print(f"{'maquina':<9}" + "".join(f"{'R='+str(int(r*100))+'%':>16}" for r in RECALLS))
    print(f"{'':<9}" + "".join(f"{'prec | inv/dia':>16}" for _ in RECALLS))
    agreg = {r: [] for r in RECALLS}
    for h, g in am.groupby("Computer"):
        tpr, fpr = curva(g.Label.values, g.margem.values)
        linha = f"  {h[9:13]:<7}"
        for r in RECALLS:
            i = int(np.searchsorted(tpr, r))
            i = min(i, len(tpr) - 1)
            t, f = tpr[i], fpr[i]
            prec = t * PREVALENCIA / max(t * PREVALENCIA + f * (1 - PREVALENCIA), 1e-9)
            alertas = (t * PREVALENCIA + f * (1 - PREVALENCIA)) * JANELAS_DIA / 5
            agreg[r].append((prec, alertas))
            linha += f"{prec*100:>7.1f}% |{alertas:>6.0f}"
        print(linha)

    print("\nMEDIA DOS 5 ANFITRIOES, e o que isso significa")
    print(f"{'sensibilidade':<16}{'precisao':>10}{'inv./dia':>11}{'% capacidade':>14}"
          f"   veredicto")
    for r in RECALLS:
        p = np.mean([x[0] for x in agreg[r]])
        a = sum(x[1] for x in agreg[r])
        pct = a / CAPACIDADE_DIA * 100
        if pct > 100:
            v = "NAO CABE num processo"
        elif p < 0.10:
            v = "cabe, mas 9 em 10 alertas sao falsos"
        elif p < 0.25:
            v = "cabe; carga de falsos alarmes pesada"
        else:
            v = "utilizavel"
        print(f"  {int(r*100)}%{'':<12}{p*100:>9.1f}%{a:>11.0f}{pct:>13.0f}%   {v}")

    print("\nPARA COMPARACAO — o mesmo calculo com o controlo trivial (n.o de caracteres)")
    print(f"{'sensibilidade':<16}{'precisao':>10}{'inv./dia':>11}")
    for r in RECALLS:
        precs, als = [], []
        for h, g in am.groupby("Computer"):
            tpr, fpr = curva(g.Label.values, g.nchar.values)
            i = min(int(np.searchsorted(tpr, r)), len(tpr) - 1)
            t, f = tpr[i], fpr[i]
            precs.append(t * PREVALENCIA /
                         max(t * PREVALENCIA + f * (1 - PREVALENCIA), 1e-9))
            als.append((t * PREVALENCIA + f * (1 - PREVALENCIA)) * JANELAS_DIA / 5)
        print(f"  {int(r*100)}%{'':<12}{np.mean(precs)*100:>9.1f}%{sum(als):>11.0f}")


if __name__ == "__main__":
    main()
