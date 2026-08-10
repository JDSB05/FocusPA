# -*- coding: utf-8 -*-
"""As MESMAS metricas do eval.py do LMD, para o detetor da empresa.

PORQUE ESTE SCRIPT EXISTE
-------------------------
O LMD e reportado com matriz de confusao, precisao, sensibilidade, F1 e especificidade,
no ponto de operacao generativo (o modelo responde literalmente 'normal' ou 'anomalous').
A migracao andou a ser reportada em AUC, o que nao e comparavel.

A AUC tem um papel legitimo e estreito: comparar contra controlos SEM treino (compressao,
n.o de caracteres), que nao tem ponto de operacao e para os quais uma matriz de confusao
obrigaria a inventar um limiar. Para decidir se o detetor presta, o que conta e o que ele
faz no ponto onde efetivamente opera.

O ponto de operacao generativo e `margem > 0`, isto e, logit('anomalous') > logit('normal'):
e exatamente a decisao que o argmax toma em producao.

SOBRE A PREVALENCIA (a parte que engana)
-----------------------------------------
A amostra de avaliacao esta equilibrada por classe. A SENSIBILIDADE e a ESPECIFICIDADE
nao dependem da prevalencia e leem-se diretamente. A PRECISAO e a F1 dependem, e por isso
sao recalculadas para a prevalencia real do ambiente (4,4 %). Reportar a precisao da
amostra equilibrada seria inflaciona-la por um fator de mais de dez.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.stdout.reconfigure(encoding="utf-8")
DIR = Path(r"C:\Users\jesus\Documents\Focuspa\analises\migracao_optc_20260731")
PREVALENCIA = 0.044


def metricas(y, prev):
    """Devolve (vn, fp, fn, vp, sens, espec, prec_prev, f1_prev)."""
    vp = int(((y[:, 0] == 1) & (y[:, 1] == 1)).sum())
    fn = int(((y[:, 0] == 1) & (y[:, 1] == 0)).sum())
    vn = int(((y[:, 0] == 0) & (y[:, 1] == 0)).sum())
    fp = int(((y[:, 0] == 0) & (y[:, 1] == 1)).sum())
    sens = vp / max(vp + fn, 1)
    espec = vn / max(vn + fp, 1)
    fpr = 1 - espec
    prec = sens * prev / max(sens * prev + fpr * (1 - prev), 1e-12)
    f1 = 2 * prec * sens / max(prec + sens, 1e-12)
    return vn, fp, fn, vp, sens, espec, prec, f1


def main():
    am = pd.read_csv(DIR / "avaliacao_cap150.csv")
    am["previsto"] = (am.margem > 0).astype(int)
    print("Detetor da empresa (OpTC), ponto de operacao generativo (margem > 0)")
    print(f"amostra equilibrada por classe; precisao e F1 recalculadas a "
          f"{PREVALENCIA*100:.1f} % de prevalencia real\n")

    print(f"{'maquina':<9}{'VN/FP/FN/VP':>20}{'sensib.':>10}{'especif.':>10}"
          f"{'precisao*':>11}{'F1*':>8}")
    tot = []
    for h, g in am.groupby("Computer"):
        y = g[["Label", "previsto"]].values
        vn, fp, fn, vp, s, e, p, f = metricas(y, PREVALENCIA)
        tot.append(g)
        print(f"  {h[9:13]:<7}{f'{vn}/{fp}/{fn}/{vp}':>20}{s*100:>9.1f}%"
              f"{e*100:>9.1f}%{p*100:>10.1f}%{f*100:>7.1f}%")
    g = pd.concat(tot)
    vn, fp, fn, vp, s, e, p, f = metricas(g[["Label", "previsto"]].values, PREVALENCIA)
    print(f"  {'TODAS':<7}{f'{vn}/{fp}/{fn}/{vp}':>20}{s*100:>9.1f}%"
          f"{e*100:>9.1f}%{p*100:>10.1f}%{f*100:>7.1f}%")

    print("\n" + "=" * 74)
    print("COMPARACAO COM O DETETOR DO LMD (eval.py, 5 160 janelas)")
    print("=" * 74)
    print(f"{'':<26}{'sensib.':>10}{'especif.':>10}{'precisao':>11}{'F1':>8}")
    print(f"  {'LMD (test split)':<24}{97.0:>9.1f}%{98.9:>9.1f}%{95.7:>10.1f}%{96.3:>7.1f}%")
    print(f"  {'LMD a prev. 2 % real':<24}{97.0:>9.1f}%{98.9:>9.1f}%{63.0:>10.1f}%"
          f"{76.3:>7.1f}%")
    print(f"  {'empresa (OpTC)':<24}{s*100:>9.1f}%{e*100:>9.1f}%{p*100:>10.1f}%"
          f"{f*100:>7.1f}%")
    print("\n  * a precisao do LMD no test split (95,7 %) e a de um conjunto com 20 % de")
    print("    anomalias; a linha seguinte e a mesma matriz lida a 2 % de prevalencia,")
    print("    que e o numero comparavel. E o calculo que a tese ja faz na sec:res-rf.")


if __name__ == "__main__":
    main()
