"""
diagnostico_atalho.py — o modelo decora PALAVRAS ou aprende COMPORTAMENTO?
==========================================================================

Não treina nada e não usa nenhum LLM. Responde a duas perguntas com medições
sobre o texto das janelas, em CPU:

  P1. O atalho EXISTE? Ou seja: dá para saber que anfitrião é, só pelo texto da
      janela? Se sim, o modelo pode aprender "que máquina é esta" em vez de
      "isto é um ataque". Mede-se treinando um classificador trivial (TF-IDF +
      regressão logística) para prever o ANFITRIÃO. Se acertar quase sempre, o
      atalho está disponível.

  P2. O atalho é o MESMO caminho que a classe? Compara-se as palavras que melhor
      preveem o ANFITRIÃO com as que melhor preveem o RÓTULO. Se forem as mesmas,
      "prever o anfitrião" e "prever a classe" são a mesma operação — e um modelo
      que minimize o erro no treino não tem incentivo para aprender comportamento.

  P3. Quanto do vocabulário do anfitrião retido é NOVO? Palavras que nunca
      apareceram no treino não podem ter significado aprendido. Se a fração for
      alta, o colapso em anfitrião novo é esperado por construção.

INTERPRETAÇÃO (escrita aqui para não se perder)
-----------------------------------------------
  - P1 alta + P2 alta  -> memorização de ambiente. O modelo distingue máquinas,
                          não comportamentos.
  - P1 alta + P2 baixa -> o atalho existe mas não coincide com a classe; o modelo
                          PODE estar a aprender comportamento.
  - P3 alta            -> mesmo sem atalho, falta vocabulário partilhado para
                          transferir seja o que for.

Uso:  python scripts/experiencias/diagnostico_atalho.py
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
TREINO = RAIZ / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
TESTE = RAIZ / "app" / "windows_dataset" / "test_lmd_split.csv"
HOST_LOO = "WINDOWS10EVAL.stefania.local"
N_TOPO = 30


def barra(t):
    print("\n" + "=" * 74 + f"\n {t}\n" + "=" * 74)


def main():
    tr = pd.read_csv(TREINO)
    te = pd.read_csv(TESTE)
    tr_semloo = tr[tr["Computer"] != HOST_LOO].reset_index(drop=True)

    barra("P1 — O ATALHO EXISTE? (dá para adivinhar o anfitrião só pelo texto?)")
    # Amostra equilibrada por anfitrião: senão a exatidão seria inflacionada
    # simplesmente por prever sempre o anfitrião maioritário.
    amostras = []
    for h, g in tr_semloo.groupby("Computer"):
        if len(g) >= 100:
            amostras.append(g.sample(min(len(g), 800), random_state=0))
    am = pd.concat(amostras).reset_index(drop=True)
    print(f"   amostra equilibrada: {len(am)} janelas de {am['Computer'].nunique()} anfitriões")
    for h, n in am["Computer"].value_counts().items():
        print(f"      {h:<36} {n}")

    vec = TfidfVectorizer(max_features=5000, lowercase=True)
    X = vec.fit_transform(am["Content"].astype(str))
    base = am["Computer"].value_counts(normalize=True).max()

    acc_host = cross_val_score(LogisticRegression(max_iter=1000), X, am["Computer"], cv=3).mean()
    print(f"\n   prever o ANFITRIÃO : {acc_host*100:6.2f}%   (acaso informado: {base*100:.2f}%)")

    acc_lbl = cross_val_score(LogisticRegression(max_iter=1000), X, am["Label"], cv=3).mean()
    base_l = am["Label"].value_counts(normalize=True).max()
    print(f"   prever o RÓTULO    : {acc_lbl*100:6.2f}%   (acaso informado: {base_l*100:.2f}%)")
    if acc_host > 0.95:
        print("\n   >> O anfitrião é trivialmente identificável pelo texto: o atalho ESTÁ")
        print("      disponível a qualquer modelo treinado sobre estas janelas.")

    barra("P2 — O ATALHO COINCIDE COM A CLASSE? (mesmas palavras?)")
    m_host = LogisticRegression(max_iter=1000).fit(X, am["Computer"])
    m_lbl = LogisticRegression(max_iter=1000).fit(X, am["Label"])
    termos = np.array(vec.get_feature_names_out())

    # importância de cada termo: magnitude do peso (somada sobre as classes)
    imp_host = np.abs(m_host.coef_).sum(axis=0)
    imp_lbl = np.abs(m_lbl.coef_).sum(axis=0)
    topo_host = set(termos[np.argsort(-imp_host)[:N_TOPO]])
    topo_lbl = set(termos[np.argsort(-imp_lbl)[:N_TOPO]])
    comuns = topo_host & topo_lbl

    print(f"   top-{N_TOPO} termos que preveem o ANFITRIÃO:")
    print("      " + ", ".join(sorted(topo_host)))
    print(f"\n   top-{N_TOPO} termos que preveem o RÓTULO:")
    print("      " + ", ".join(sorted(topo_lbl)))
    print(f"\n   SOBREPOSIÇÃO: {len(comuns)}/{N_TOPO} termos ({len(comuns)*100/N_TOPO:.0f}%)")
    if comuns:
        print("      " + ", ".join(sorted(comuns)))
    if len(comuns) / N_TOPO > 0.3:
        print("\n   >> As palavras que identificam a MÁQUINA são em boa parte as mesmas que")
        print("      decidem a CLASSE: prever o anfitrião e prever o rótulo é, neste")
        print("      conjunto, quase a mesma operação. É memorização de ambiente.")

    barra("P3 — VOCABULÁRIO DO ANFITRIÃO RETIDO QUE NUNCA FOI VISTO NO TREINO")
    te_loo = te[te["Computer"] == HOST_LOO]
    v_tr = TfidfVectorizer(max_features=20000, lowercase=True).fit(tr_semloo["Content"].astype(str))
    v_te = TfidfVectorizer(max_features=20000, lowercase=True).fit(te_loo["Content"].astype(str))
    voc_tr, voc_te = set(v_tr.get_feature_names_out()), set(v_te.get_feature_names_out())
    novos = voc_te - voc_tr
    print(f"   vocabulário do treino (sem {HOST_LOO}): {len(voc_tr)}")
    print(f"   vocabulário do anfitrião retido        : {len(voc_te)}")
    print(f"   termos NOVOS (nunca vistos no treino)  : {len(novos)} "
          f"({len(novos)*100/max(1,len(voc_te)):.1f}% do vocabulário do anfitrião)")
    print(f"\n   exemplos: {', '.join(sorted(novos)[:12])}")

    barra("CONCLUSÃO")
    print(f"   Anfitrião previsível pelo texto : {acc_host*100:.1f}%")
    print(f"   Sobreposição atalho/classe      : {len(comuns)*100/N_TOPO:.0f}%")
    print(f"   Vocabulário novo no host retido : {len(novos)*100/max(1,len(voc_te)):.1f}%")
    print()
    if acc_host > 0.95 and len(comuns) / N_TOPO > 0.3:
        print("   VEREDICTO: o conjunto premeia memorizar o ambiente. Um modelo que")
        print("   minimize o erro de treino não precisa de aprender comportamento, e")
        print("   por isso não generaliza para uma máquina nova. A correção é do")
        print("   CONJUNTO DE DADOS (cada anfitrião precisa das duas classes), não do")
        print("   modelo nem do limiar.")
    else:
        print("   VEREDICTO: o atalho não domina; procurar a causa noutro lado.")
    print("=" * 74)


if __name__ == "__main__":
    main()
