"""
ablacao_canonicalizacao.py — o atalho de ambiente foi REMOVIDO ou apenas ESCONDIDO?
===================================================================================

PORQUÊ (relatório §2.2 — a experiência de maior razão evidência/esforço em falta)
--------------------------------------------------------------------------------
O `diagnostico_atalho.py` provou que o anfitrião é adivinhável pelo texto (atalho
disponível) e o `teste_umaclasse.py` obteve AUC ~0,92 no anfitrião retido. Falta a
pergunta que qualquer júri faz: **esse 0,92 não será o mesmo atalho outra vez?**

Esta ablação mede as duas coisas ao mesmo tempo, nos MESMOS dados e nos MESMOS
níveis de canonicalização:

  (a) exatidão de um classificador de ANFITRIÃO  -> quanto atalho ainda existe;
  (b) AUC do detetor de uma classe               -> quanto sinal sobrou.

MÉTRICA FALSIFICÁVEL, definida ANTES de correr (relatório §2.2, passo 2)
------------------------------------------------------------------------
Se a exatidão a prever o anfitrião cair de ~98 % para perto do acaso informado
(1/n_anfitriões), o atalho foi removido. Se ficar acima de ~50 %, NÃO foi — e resta
identidade de ambiente por remover.

As duas leituras possíveis do resultado, ambas publicáveis:
  - AUC mantém-se com o atalho removido  -> o sinal é comportamental. Fecha o argumento.
  - AUC cai com o atalho removido        -> parte do 0,92 ERA identidade de ambiente.
    É um resultado negativo, e é preciso conhecê-lo ANTES de escrever o capítulo.

ISOLAMENTO: só lê CSVs; não escreve nada fora de `logs/ablacao/`; não toca no pipeline.

Uso:
    python scripts/experiencias/ablacao_canonicalizacao.py                  # níveis 0,1,2
    python scripts/experiencias/ablacao_canonicalizacao.py --niveis 0 1     # mais rápido
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "migracao"))
from canonicalizacao import canonicalizar_serie  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
TREINO = RAIZ / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
TESTE = RAIZ / "app" / "windows_dataset" / "test_lmd_split.csv"
SAIDA = RAIZ / "logs" / "ablacao"
HOST_LOO = "WINDOWS10EVAL.stefania.local"
N_TOPO = 30
N_AJUSTE = 3000          # janelas benignas usadas no detetor de uma classe
MAX_POR_HOST = 800       # amostra equilibrada para o classificador de anfitrião


def auc(y, s):
    """Probabilidade de uma janela de ataque pontuar acima de uma benigna (empates a meio)."""
    y = np.asarray(y, int)
    s = np.asarray(s, float)
    ok = ~np.isnan(s)
    y, s = y[ok], s[ok]
    pos, neg = (y == 1).sum(), (y == 0).sum()
    if not pos or not neg:
        return float("nan")
    ordem = np.argsort(s, kind="mergesort")
    r = np.empty(len(s), float)
    r[ordem] = np.arange(1, len(s) + 1)
    vals, inv, cont = np.unique(s, return_inverse=True, return_counts=True)
    soma = np.zeros(len(vals))
    np.add.at(soma, inv, r)
    r = (soma / cont)[inv]
    return (r[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg)


def medir_nivel(nivel, tr_semloo, amostra, benigno_outros, benigno_proprio, teste_host,
                n_seeds=3):
    """Corre as quatro medições sobre o mesmo nível de canonicalização."""
    print("\n" + "=" * 78)
    print(f" NÍVEL N{nivel}  " + {0: "(cru — controlo)",
                                 1: "(identificadores voláteis removidos)",
                                 2: "(N1 + interior dos caminhos colapsado)"}[nivel])
    print("=" * 78, flush=True)

    can = lambda df: canonicalizar_serie(df["Content"].astype(str), df["Computer"], nivel)
    am_txt = can(amostra)
    te_txt = can(teste_host)

    # --- (a) o atalho ainda existe? -----------------------------------------
    vec = TfidfVectorizer(max_features=5000, lowercase=True)
    X = vec.fit_transform(am_txt)
    acaso_host = amostra["Computer"].value_counts(normalize=True).max()
    acaso_uniforme = 1.0 / amostra["Computer"].nunique()
    acc_host = cross_val_score(LogisticRegression(max_iter=1000), X, amostra["Computer"], cv=3).mean()
    acc_lbl = cross_val_score(LogisticRegression(max_iter=1000), X, amostra["Label"], cv=3).mean()
    print(f"   prever o ANFITRIÃO : {acc_host*100:6.2f}%   "
          f"(acaso informado {acaso_host*100:.1f}% | uniforme {acaso_uniforme*100:.1f}%)")
    print(f"   prever o RÓTULO    : {acc_lbl*100:6.2f}%")

    # --- (b) o atalho coincide com a classe? --------------------------------
    termos = np.array(vec.get_feature_names_out())
    m_h = LogisticRegression(max_iter=1000).fit(X, amostra["Computer"])
    m_l = LogisticRegression(max_iter=1000).fit(X, amostra["Label"])
    ordem_h = np.argsort(-np.abs(m_h.coef_).sum(axis=0))
    topo_h = set(termos[ordem_h[:N_TOPO]])
    topo_l = set(termos[np.argsort(-np.abs(m_l.coef_).sum(axis=0))[:N_TOPO]])
    comuns = topo_h & topo_l
    print(f"   sobreposição atalho/classe (top-{N_TOPO}): {len(comuns)*100/N_TOPO:.0f}%"
          + (f"  [{', '.join(sorted(comuns)[:8])}]" if comuns else ""))
    # os termos que SOBRAM a identificar a máquina são a prova de onde vive o atalho
    print(f"   termos que mais identificam o anfitrião: "
          f"{', '.join(termos[ordem_h[:12]])}")

    # --- (c) vocabulário novo no anfitrião retido ---------------------------
    tr_txt = canonicalizar_serie(tr_semloo["Content"].astype(str), tr_semloo["Computer"], nivel)
    v_tr = TfidfVectorizer(max_features=20000).fit(tr_txt)
    v_te = TfidfVectorizer(max_features=20000).fit(te_txt)
    voc_tr, voc_te = set(v_tr.get_feature_names_out()), set(v_te.get_feature_names_out())
    novos = voc_te - voc_tr
    pct_novos = len(novos) * 100 / max(1, len(voc_te))
    print(f"   vocabulário novo no anfitrião retido : {pct_novos:5.1f}%  "
          f"({len(novos)} de {len(voc_te)} termos)")

    # --- (d) o sinal de uma classe sobrevive? -------------------------------
    # Várias amostras do conjunto de ajuste, não uma: com uma só amostra a diferença
    # entre níveis fica dentro da variabilidade da amostragem e conclui-se o que não
    # se pode. (Aprendido nesta sessão: a leitura de uma execução única inverteu-se
    # ao repetir com 3 amostras.)
    y = teste_host["Label"].values.astype(int)
    aucs, dps = {}, {}
    for nome, treino_df in (("transferido", benigno_outros), ("próprio", benigno_proprio)):
        if len(treino_df) < 20:
            aucs[nome], dps[nome] = float("nan"), float("nan")
            continue
        vals = []
        for seed in range(n_seeds):
            sub = (treino_df.sample(min(N_AJUSTE, len(treino_df)), random_state=seed)
                   if len(treino_df) > N_AJUSTE else treino_df)
            v = TfidfVectorizer(max_features=3000, lowercase=True)
            Xtr = v.fit_transform(can(sub)).toarray()
            Xte = v.transform(te_txt).toarray()
            mod = IsolationForest(n_estimators=300, random_state=seed).fit(Xtr)
            vals.append(auc(y, -mod.score_samples(Xte)))
            if len(treino_df) <= N_AJUSTE:
                break
        aucs[nome], dps[nome] = float(np.mean(vals)), float(np.std(vals))
    print(f"   AUC uma classe — transferido (outros anfitriões) : "
          f"{aucs['transferido']:.4f} ± {dps['transferido']:.4f}")
    print(f"   AUC uma classe — próprio (mesmo anfitrião)       : "
          f"{aucs['próprio']:.4f} ± {dps['próprio']:.4f}")

    return {"nivel": nivel, "acc_host": acc_host, "acc_label": acc_lbl,
            "acaso_uniforme": acaso_uniforme, "sobreposicao": len(comuns) / N_TOPO,
            "voc_novo": pct_novos / 100, "auc_transferido": aucs["transferido"],
            "auc_transferido_dp": dps["transferido"], "auc_proprio": aucs["próprio"],
            "auc_proprio_dp": dps["próprio"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--niveis", type=int, nargs="+", default=[0, 1, 2])
    args = ap.parse_args()

    tr = pd.read_csv(TREINO, usecols=["Content", "Label", "Computer"])
    te = pd.read_csv(TESTE, usecols=["Content", "Label", "Computer"])
    tr_semloo = tr[tr["Computer"] != HOST_LOO].reset_index(drop=True)
    teste_host = te[te["Computer"] == HOST_LOO].reset_index(drop=True)

    # amostra equilibrada: sem isto a exatidão é inflacionada por prever sempre
    # o anfitrião maioritário (LAPTOP-ROPR18AK tem 16 398 das 20 274 janelas)
    amostra = pd.concat([g.sample(min(len(g), MAX_POR_HOST), random_state=0)
                         for _, g in tr_semloo.groupby("Computer") if len(g) >= 100]
                        ).reset_index(drop=True)
    benigno_outros = tr_semloo[tr_semloo["Label"] == 0]   # amostrado dentro de medir_nivel
    benigno_proprio = tr[(tr["Computer"] == HOST_LOO) & (tr["Label"] == 0)]

    y = teste_host["Label"].values.astype(int)
    print("=" * 78)
    print(" ABLAÇÃO DA IDENTIDADE DE AMBIENTE")
    print("=" * 78)
    print(f"   amostra do classificador : {len(amostra)} janelas, "
          f"{amostra['Computer'].nunique()} anfitriões")
    print(f"   ajuste de uma classe     : {len(benigno_outros)} janelas benignas de outros | "
          f"{len(benigno_proprio)} do próprio")
    print(f"   avaliação                : {HOST_LOO} — {(y==0).sum()} benignas / "
          f"{(y==1).sum()} ataque")

    linhas = [medir_nivel(n, tr_semloo, amostra, benigno_outros, benigno_proprio, teste_host)
              for n in args.niveis]

    print("\n" + "=" * 78)
    print(" RESUMO")
    print("=" * 78)
    print(f"   {'nível':<6}{'anfitrião':>11}{'rótulo':>9}{'sobrep.':>9}"
          f"{'voc.novo':>10}{'AUC transf.':>18}{'AUC próprio':>18}")
    for r in linhas:
        print(f"   N{r['nivel']:<5}{r['acc_host']*100:>10.1f}%{r['acc_label']*100:>8.1f}%"
              f"{r['sobreposicao']*100:>8.0f}%{r['voc_novo']*100:>9.1f}%"
              f"{r['auc_transferido']:>12.4f}±{r['auc_transferido_dp']:<5.3f}"
              f"{r['auc_proprio']:>12.4f}±{r['auc_proprio_dp']:<5.3f}")

    base = linhas[0]
    print("\n" + "=" * 78)
    print(" LEITURA")
    print("=" * 78)
    for r in linhas[1:]:
        d_atalho = (base["acc_host"] - r["acc_host"]) * 100
        # a AUC de referência do resultado 7 é a TRANSFERIDA (anfitrião nunca visto);
        # a do próprio anfitrião é o cenário de recolha passiva e reporta-se a seguir
        d_auc = r["auc_transferido"] - base["auc_transferido"]
        d_prop = r["auc_proprio"] - base["auc_proprio"]
        print(f"\n   N{r['nivel']} vs N0: atalho {d_atalho:+.1f} p.p. | "
              f"AUC transferida {d_auc:+.4f} | AUC própria {d_prop:+.4f}")
        if r["acc_host"] <= r["acaso_uniforme"] * 2:
            print("      >> O atalho FOI removido (exatidão perto do acaso).")
        elif r["acc_host"] > 0.5:
            print("      >> O atalho NÃO foi removido: o que identifica a máquina não são os")
            print("         identificadores voláteis, são os NOMES do software instalado —")
            print("         inventário e comportamento no mesmo campo (ver termos acima).")
        # só se declara diferença se ela exceder duas vezes a variabilidade da amostragem
        ruido = 2 * (base["auc_transferido_dp"] + r["auc_transferido_dp"])
        if not np.isnan(d_auc):
            if abs(d_auc) <= max(ruido, 0.01):
                print(f"      >> A AUC transferida NÃO muda de forma distinguível do ruído de")
                print(f"         amostragem (|Δ| {abs(d_auc):.4f} vs limiar {max(ruido,0.01):.4f}):")
                print("         o sinal transferido não estava no que este nível removeu.")
            elif d_auc < 0:
                print("      >> A AUC transferida CAI acima do ruído: parte do sinal transferido")
                print("         ERA identidade de ambiente. Reportar antes que o júri o pergunte.")
            else:
                print("      >> A AUC transferida SOBE acima do ruído: o que foi removido")
                print("         atrapalhava a transferência.")
        if d_prop > 0.02:
            print("      >> A AUC do PRÓPRIO anfitrião SOBE: para quem aprende o normal da")
            print("         própria máquina, os identificadores voláteis eram ruído — é o")
            print("         cenário de recolha passiva e beneficia da canonicalização.")
    print("=" * 78)

    SAIDA.mkdir(parents=True, exist_ok=True)
    destino = SAIDA / "ablacao_canonicalizacao.csv"
    pd.DataFrame(linhas).to_csv(destino, index=False)
    print(f"\nresultados em {destino}")


if __name__ == "__main__":
    main()
