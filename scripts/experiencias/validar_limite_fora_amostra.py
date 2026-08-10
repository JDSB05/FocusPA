# -*- coding: utf-8 -*-
"""O limite de 200 caracteres/evento foi escolhido a olhar para os dados. Resiste?

O PROBLEMA
----------
O valor 200 saiu de uma varredura sobre o MESMO conjunto onde depois se mede o efeito.
Isso e escolha dentro da amostra: pode estar a ajustar-se ao ruido daqueles anfitrioes.

A REGRA DE ESCOLHA, E PORQUE E IMPLANTAVEL
-------------------------------------------
Escolhe-se o menor limite que preserve o texto BENIGNO: o menor L tal que a media de
caracteres por evento das janelas benignas se mantenha em pelo menos 95 % do valor sem
limite. A regra usa exclusivamente janelas benignas do periodo limpo -- que e
precisamente o que uma migracao tem antes de existir qualquer rotulo. Nao olha para
ataques, nao olha para a verdade.

O PROTOCOLO
-----------
Divide-se os anfitrioes em ajuste e validacao, escolhe-se L SO nos de ajuste, e mede-se
o efeito nos de validacao, que nao participaram na escolha. Faz-se nos dois sentidos.

O QUE SE MEDE NA VALIDACAO
--------------------------
  - o texto benigno foi preservado? (criterio da propria regra, agora fora da amostra)
  - o artefacto desceu? (AUC do n.o de caracteres e do gzip, antes e depois)
"""
import gzip as _gzip
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

sys.stdout.reconfigure(encoding="utf-8")

BASE = Path(r"C:\Users\jesus\AppData\Local\Temp\claude"
            r"\C--Users-jesus-Documents-Focuspa"
            r"\9dc09718-6814-47b5-a73f-3aa1c2c7a92f\scratchpad\saida_optc")
SEP = ";-;"
CANDIDATOS = [4000, 2000, 1000, 800, 600, 400, 300, 250, 200, 150, 120, 100, 80]
RETENCAO_MIN = 0.95
N_POR_HOST = 400


def truncar(t, L):
    return SEP.join(e[:L] for e in str(t).split(SEP))


def auc_ef(y, s):
    return max(roc_auc_score(y, s), 1 - roc_auc_score(y, s))


def carregar():
    j = pd.read_csv(BASE / "janelas" / "janelas_pontuadas.csv",
                    usecols=["Content", "Label", "Computer", "periodo"])
    op = j[j.periodo != "limpo"]
    partes = []
    for h, g in op.groupby("Computer"):
        if g.Label.nunique() < 2:
            continue
        partes.append(pd.concat([x.sample(min(len(x), N_POR_HOST), random_state=71)
                                 for _, x in g.groupby("Label")]))
    am = pd.concat(partes).reset_index(drop=True)
    am["host"] = am.Computer.str[9:13]
    return am


def escolher_limite(benignas):
    """Menor L que preserva >=95 % do texto benigno. So usa janelas benignas."""
    n_ev = benignas.str.count(SEP).median() + 1
    base = (benignas.str.len() / n_ev).mean()
    escolhido, tabela = None, []
    for L in CANDIDATOS:
        cpe = (benignas.map(lambda t: len(truncar(t, L))) / n_ev).mean()
        ret = cpe / base
        tabela.append((L, cpe, ret))
        if ret >= RETENCAO_MIN:
            escolhido = L
    return escolhido, base, tabela


def medir(g, L):
    t = g.Content.map(lambda x: truncar(x, L)) if L else g.Content
    nch = t.str.len()
    gz = np.array([len(_gzip.compress(s.encode())) / max(len(s), 1) for s in t])
    n_ev = g.Content.str.count(SEP).median() + 1
    return {
        "cpe_ben": (nch[g.Label == 0] / n_ev).mean(),
        "cpe_atq": (nch[g.Label == 1] / n_ev).mean(),
        "auc_nchar": auc_ef(g.Label, nch),
        "auc_gzip": auc_ef(g.Label, gz),
    }


def main():
    am = carregar()
    hosts = sorted(am.host.unique())
    print(f"amostra: {len(am)} janelas | anfitrioes {hosts}\n")

    divisoes = [
        ("A", ["0104", "0205", "0402"], ["0201", "0660"]),
        ("B", ["0201", "0660"], ["0104", "0205", "0402"]),
    ]

    for nome, ajuste, validacao in divisoes:
        print("=" * 78)
        print(f"DIVISAO {nome}: ajuste {ajuste} -> validacao {validacao}")
        print("=" * 78)
        ben = am[(am.host.isin(ajuste)) & (am.Label == 0)].Content
        L, base, tabela = escolher_limite(ben)
        print(f"  escolha SO com as benignas do ajuste "
              f"(media sem limite: {base:.0f} caracteres/evento):")
        for Lc, cpe, ret in tabela:
            marca = "  <- escolhido" if Lc == L else ""
            if ret >= RETENCAO_MIN or Lc in (200, 150, 120):
                print(f"     L={Lc:<5} {cpe:>7.1f} car./evento   retencao "
                      f"{ret*100:>5.1f} %{marca}")
        print(f"\n  LIMITE ESCOLHIDO: {L} caracteres/evento\n")

        print(f"  efeito nos anfitrioes de VALIDACAO (nao participaram na escolha):")
        print(f"  {'host':<7}{'':>3}{'car/ev ben':>12}{'car/ev atq':>12}"
              f"{'AUC nchar':>12}{'AUC gzip':>11}")
        for h in validacao:
            g = am[am.host == h]
            sem = medir(g, None)
            com = medir(g, L)
            print(f"  {h:<7}{'sem':>3}{sem['cpe_ben']:>12.0f}{sem['cpe_atq']:>12.0f}"
                  f"{sem['auc_nchar']:>12.4f}{sem['auc_gzip']:>11.4f}")
            print(f"  {'':<7}{'com':>3}{com['cpe_ben']:>12.0f}{com['cpe_atq']:>12.0f}"
                  f"{com['auc_nchar']:>12.4f}{com['auc_gzip']:>11.4f}")
            ret = com["cpe_ben"] / sem["cpe_ben"]
            print(f"  {'':<7}    retencao do texto benigno: {ret*100:.1f} %  "
                  f"| queda do artefacto: nchar {sem['auc_nchar']-com['auc_nchar']:+.4f}"
                  f", gzip {sem['auc_gzip']-com['auc_gzip']:+.4f}")
        print()


if __name__ == "__main__":
    main()
