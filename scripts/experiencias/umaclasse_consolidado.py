"""
umaclasse_consolidado.py — a via de uma classe, medida a sério
==============================================================

PORQUÊ (relatório §2.1 e §2.4)
------------------------------
O resultado 7 (TF-IDF + IsolationForest, AUC 0,9153–0,9255 no anfitrião retido) é o
melhor sinal do projeto, mas o número sozinho não é defensável: as duas execuções
mediam a variância do IsolationForest, não a do protocolo, e não havia comparação com
outros detetores nem com o piso trivial. Este script fecha isso:

  1. VARIÂNCIA DO PROTOCOLO — repete com várias amostras do conjunto de ajuste.
     ⚠️ Limite honesto do LMD, encontrado ao escrever isto: **não é possível variar o
     conjunto de ANFITRIÕES de treino**, porque só o `LAPTOP-ROPR18AK` tem janelas
     benignas em quantidade (16 397; o WIN-J23 tem 10, os attackrange têm 0). A
     variação medível é sobre amostras do mesmo anfitrião. É mais uma consequência
     concreta da estrutura mono-classe do dataset (decisão 6 do CLAUDE.md).

  2. QUATRO DETETORES DE UMA CLASSE, porque o ADBench (NeurIPS 2022) mostra que nenhum
     algoritmo não supervisionado domina e a escolha importa mais que a sofisticação:
     IsolationForest, LOF, OC-SVM e ECOD. O ECOD está implementado aqui em ~15 linhas
     (CDF empírica por dimensão) para não acrescentar a dependência `pyod`.

  3. QUATRO REPRESENTAÇÕES, incluindo a que ataca a medição 5 (92,2 % de vocabulário
     inédito): n-gramas de CARATERES resolvem OOV por construção — subcadeias
     partilhadas entre palavras nunca vistas. É o controlo barato ao hashing
     hierárquico do Kairos (relatório §2.4), que custa muito mais e não está ablacionado
     no artigo original.

  4. O PISO TRIVIAL (razão de compressão gzip, `controlo_trivial.py`) como coluna, não
     como nota de rodapé: qualquer representação que não o bata não contribui nada.

  5. CALIBRAÇÃO SEM RÓTULOS E PRECISÃO A PREVALÊNCIA REALISTA, que é o que decide se o
     2.º estágio aguenta o caudal — o número que falta para a arquitetura ser defendida
     com dados em vez de com argumento.

Uso:
    python scripts/experiencias/umaclasse_consolidado.py
    python scripts/experiencias/umaclasse_consolidado.py --seeds 3 --ajuste 2000   # mais rápido
"""

import argparse
import gzip
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import (HashingVectorizer, TfidfTransformer,
                                             TfidfVectorizer)
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "migracao"))
from canonicalizacao import canonicalizar_serie  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
TREINO = RAIZ / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
TESTE = RAIZ / "app" / "windows_dataset" / "test_lmd_split.csv"
SAIDA = RAIZ / "logs" / "ablacao"
HOST = "WINDOWS10EVAL.stefania.local"
FILTRAGEM_2E = 0.2245     # taxa medida de FPs filtrados pelo RCA (sessão de referência)


def auc(y, s):
    y, s = np.asarray(y, int), np.asarray(s, float)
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


# --------------------------------------------------------------------------
# Detetores de uma classe. Todos com a mesma assinatura: ajustam-se só a
# benigno e devolvem "mais alto = mais anómalo".
# --------------------------------------------------------------------------
def det_iforest(Xtr, Xte, seed):
    m = IsolationForest(n_estimators=300, random_state=seed).fit(Xtr)
    return -m.score_samples(Xte)


def det_lof(Xtr, Xte, seed):
    m = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Xtr)
    return -m.score_samples(Xte)


def det_ocsvm(Xtr, Xte, seed):
    m = OneClassSVM(kernel="linear", nu=0.1).fit(Xtr)
    return -m.score_samples(Xte)


def det_ecod(Xtr, Xte, seed):
    """ECOD (Li et al., TKDE 2022) — CDF empírica por dimensão, sem hiperparâmetros.

    Para cada dimensão estima-se a probabilidade da cauda esquerda e da direita a
    partir do conjunto benigno, e agrega-se `-log p` sobre as dimensões. É paramétrico,
    determinístico e corre em segundos: exatamente o tipo de linha de base que o
    ADBench recomenda comparar antes de assumir que é preciso algo sofisticado.
    """
    n = Xtr.shape[0]
    # posto de cada valor de teste dentro da distribuição de treino, por dimensão
    esq = np.vstack([np.searchsorted(np.sort(Xtr[:, j]), Xte[:, j], "right")
                     for j in range(Xtr.shape[1])]).T / (n + 1)
    dir_ = 1.0 - esq
    eps = 1.0 / (n + 1)
    return np.maximum(-np.log(np.maximum(esq, eps)),
                      -np.log(np.maximum(dir_, eps))).sum(axis=1)


DETETORES = {"IsolationForest": det_iforest, "LOF": det_lof,
             "OC-SVM": det_ocsvm, "ECOD": det_ecod}


# --------------------------------------------------------------------------
# Representações
# --------------------------------------------------------------------------
def estat_triviais(textos):
    """As mesmas estatísticas do `controlo_trivial.py`, como representação de 3 colunas."""
    saida = []
    for t in textos:
        t = str(t)
        evs = [e for e in t.split(";-;") if e.strip()]
        bits = 8.0 * len(gzip.compress(t.encode("utf-8"), 9))
        saida.append([bits / max(len(t), 1), len(set(evs)) / max(len(evs), 1), float(len(t))])
    return np.array(saida)


def construir(nome_rep, txt_ajuste, outros, n_feat):
    """Vetoriza o conjunto de ajuste e, com o MESMO vocabulário, os restantes conjuntos.

    `outros` é uma lista de listas de texto (calibração, avaliação). O vocabulário sai
    sempre só do ajuste: é a única forma honesta de simular um anfitrião nunca visto.
    """
    if nome_rep == "estatísticas triviais":
        return estat_triviais(txt_ajuste), [estat_triviais(o) for o in outros]

    if nome_rep == "TF-IDF palavra (canon. N1)":
        txt_ajuste = canonicalizar_serie(txt_ajuste, [""] * len(txt_ajuste), 1)
        outros = [canonicalizar_serie(o, [""] * len(o), 1) for o in outros]
        nome_rep = "TF-IDF palavra"

    if nome_rep == "TF-IDF palavra":
        v = TfidfVectorizer(max_features=n_feat, lowercase=True)
        Xa = v.fit_transform(txt_ajuste).toarray()
        return Xa, [v.transform(o).toarray() for o in outros]

    if nome_rep == "TF-IDF char 3-5 (OOV-safe)":
        # n-gramas de carateres 3–5 com hashing: resolvem OOV por construção. Uma palavra
        # nunca vista (`mimikatz.exe`) partilha subcadeias com palavras vistas (`.exe`),
        # logo tem representação não trivial sem retreino nem gestão de vocabulário.
        # É o que ataca a medição 5 (92,2 % de vocabulário inédito no anfitrião retido).
        h = HashingVectorizer(analyzer="char_wb", ngram_range=(3, 5), n_features=2 ** 15,
                              alternate_sign=False, norm=None)
        t = TfidfTransformer()
        Xa = t.fit_transform(h.transform(txt_ajuste))
        col = np.asarray(Xa.sum(axis=0)).ravel().argsort()[::-1][:n_feat]
        return Xa[:, col].toarray(), [t.transform(h.transform(o))[:, col].toarray()
                                      for o in outros]

    raise ValueError(nome_rep)


REPRESENTACOES = ["TF-IDF palavra", "TF-IDF palavra (canon. N1)",
                  "TF-IDF char 3-5 (OOV-safe)", "estatísticas triviais"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5, help="amostras independentes do ajuste")
    ap.add_argument("--ajuste", type=int, default=2000, help="janelas benignas por amostra")
    ap.add_argument("--features", type=int, default=2000)
    args = ap.parse_args()

    tr = pd.read_csv(TREINO, usecols=["Content", "Label", "Computer"])
    te = pd.read_csv(TESTE, usecols=["Content", "Label", "Computer"])
    te_h = te[te["Computer"] == HOST].reset_index(drop=True)
    y = te_h["Label"].values.astype(int)
    texto_te = te_h["Content"].astype(str).tolist()

    pool = tr[(tr["Computer"] != HOST) & (tr["Label"] == 0)].reset_index(drop=True)
    proprio = tr[(tr["Computer"] == HOST) & (tr["Label"] == 0)].reset_index(drop=True)

    print("=" * 92)
    print(" VIA DE UMA CLASSE — consolidação")
    print("=" * 92)
    print(f"   ajuste (transferido) : {len(pool)} janelas benignas de "
          f"{pool['Computer'].nunique()} anfitrião(ões) — "
          f"{dict(pool['Computer'].value_counts())}")
    print(f"   ajuste (próprio)     : {len(proprio)} janelas benignas do próprio {HOST}")
    print(f"   avaliação            : {(y==0).sum()} benignas / {(y==1).sum()} ataque")
    print(f"   protocolo            : {args.seeds} amostras de {args.ajuste} janelas × "
          f"{len(DETETORES)} detetores")

    # piso trivial, para estar em todas as tabelas
    trivial = estat_triviais(texto_te)
    auc_gzip = auc(y, trivial[:, 0])
    print(f"\n   PISO TRIVIAL (razão de compressão gzip, sem treino): AUC {auc_gzip:.4f}")

    # --- conjuntos, por cenário ------------------------------------------------
    # O conjunto de CALIBRAÇÃO é sempre telemetria do anfitrião alvo tida por limpa:
    # é o "período de recolha" que a organização consegue fazer passivamente antes de
    # ligar o detetor. No cenário próprio, parte dele serve de ajuste e o resto de
    # calibração — nunca as mesmas janelas para as duas coisas.
    proprio_txt = proprio["Content"].astype(str).tolist()
    corte = max(1, int(len(proprio_txt) * 2 / 3))
    conjuntos = {
        "transferido": {"fonte": pool["Content"].astype(str).tolist(),
                        "cal": proprio_txt},
        "próprio": {"fonte": proprio_txt[:corte], "cal": proprio_txt[corte:]},
    }
    print(f"   calibração           : {len(conjuntos['transferido']['cal'])} janelas limpas do "
          f"alvo (transferido) | {len(conjuntos['próprio']['cal'])} (próprio)")

    def pontuar(nome_rep, nome_det, cenario, seed):
        """Devolve (scores de calibração, scores de avaliação) para uma configuração."""
        fonte = conjuntos[cenario]["fonte"]
        n = min(args.ajuste, len(fonte))
        rng = np.random.default_rng(seed)
        amostra = [fonte[i] for i in rng.choice(len(fonte), n, replace=False)]
        Xa, (Xcal, Xte) = construir(nome_rep, amostra,
                                    [conjuntos[cenario]["cal"], texto_te], args.features)
        det = DETETORES[nome_det]
        # o detetor é ajustado uma vez e aplicado aos dois conjuntos, para o limiar
        # calibrado ser comparável com as pontuações avaliadas
        s = det(Xa, np.vstack([Xcal, Xte]), seed)
        return s[:len(Xcal)], s[len(Xcal):]

    linhas = []
    for cenario in ("transferido", "próprio"):
        n_fonte = len(conjuntos[cenario]["fonte"])
        seeds = range(args.seeds) if n_fonte > args.ajuste else range(1)
        for nome_rep in REPRESENTACOES:
            for nome_det in DETETORES:
                vals = [auc(y, pontuar(nome_rep, nome_det, cenario, s)[1]) for s in seeds]
                linhas.append({"cenario": cenario, "representacao": nome_rep,
                               "detetor": nome_det, "auc_media": float(np.mean(vals)),
                               "auc_dp": float(np.std(vals)), "n_exec": len(vals)})
                print(f"   [{cenario:<11}] {nome_rep:<28} {nome_det:<16} "
                      f"AUC {np.mean(vals):.4f} ± {np.std(vals):.4f}", flush=True)

    res = pd.DataFrame(linhas)

    print("\n" + "=" * 92)
    print(" RESUMO — AUC média ± desvio-padrão entre amostras de ajuste")
    print("=" * 92)
    for cenario in ("transferido", "próprio"):
        print(f"\n   cenário: {cenario.upper()}"
              + ("   (aprende o normal de OUTRAS máquinas — leave-one-host-out)"
                 if cenario == "transferido" else
                 "   (aprende o normal da PRÓPRIA máquina — recolha passiva)"))
        sub = res[res["cenario"] == cenario]
        print(f"   {'representação':<30}" + "".join(f"{d:>18}" for d in DETETORES))
        for rep_nome in sub["representacao"].unique():
            linha = f"   {rep_nome:<30}"
            for d in DETETORES:
                r = sub[(sub["representacao"] == rep_nome) & (sub["detetor"] == d)]
                linha += f"{r['auc_media'].iloc[0]:>11.4f}±{r['auc_dp'].iloc[0]:<6.3f}"
            print(linha)
        print(f"   {'piso trivial (gzip, sem treino)':<30}{auc_gzip:>11.4f}")

    # ---------------------------------------------------------------
    # Calibração sem rótulos + precisão a prevalência realista
    # ---------------------------------------------------------------
    melhor = res.loc[res["auc_media"].idxmax()]
    print("\n" + "=" * 92)
    print(f" CALIBRAÇÃO SEM RÓTULOS — melhor configuração: {melhor['representacao']} + "
          f"{melhor['detetor']} ({melhor['cenario']}, AUC {melhor['auc_media']:.4f})")
    print("=" * 92)
    print("   O limiar é o percentil p das pontuações de um PERÍODO DE RECOLHA LIMPA do")
    print("   anfitrião alvo — janelas suas que não entraram no ajuste. Não usa um único")
    print("   rótulo de ataque, e é reproduzível em produção: a organização recolhe")
    print("   passivamente durante um período e assume que é maioritariamente rotina.")
    print("   ⚠️ NÃO se calibra pelo percentil do conjunto avaliado: neste replay 71,5 %")
    print("      das janelas são ataque, e esse percentil cairia dentro da distribuição")
    print("      dos ataques (dá especificidade 100 % e sensibilidade ~28 %, um artefacto).")

    s_cal, s_te = pontuar(melhor["representacao"], melhor["detetor"], melhor["cenario"], 0)

    n_ben = int((y == 0).sum())
    print(f"\n   {'percentil':>10}{'especificidade':>16}{'sensibilidade':>15}"
          f"{'P@1%':>9}{'P@2%':>9}{'P@5%':>9}{'P@2% c/ 2.º est.':>18}")
    for p in (80, 90, 95, 99):
        lim = np.percentile(s_cal, p)
        tpr = float((s_te[y == 1] > lim).mean())
        fpr = float((s_te[y == 0] > lim).mean())
        # Regra dos três: com 0 falsos positivos em n benignas, o limite superior a
        # 95 % da FPR é 3/n. Sem isto, um FPR=0 medido em 47 janelas daria precisão
        # 100 % a qualquer prevalência — um número que não se pode reportar.
        fpr_c = max(fpr, 3.0 / n_ben)

        def prec(pi, f=0.0):
            return (tpr * pi) / max(tpr * pi + fpr_c * (1 - f) * (1 - pi), 1e-9)

        print(f"   {p:>9}%{(1-fpr)*100:>15.1f}%{tpr*100:>14.1f}%"
              f"{prec(0.01)*100:>8.1f}%{prec(0.02)*100:>8.1f}%{prec(0.05)*100:>8.1f}%"
              f"{prec(0.02, FILTRAGEM_2E)*100:>17.1f}%"
              + ("   (FPR=0: usado o limite 3/n)" if fpr == 0 else ""))
    print(f"\n   P@x% = precisão se a prevalência real de janelas de ataque for x%.")
    print(f"   A última coluna aplica a filtragem de FPs medida no 2.º estágio "
          f"({FILTRAGEM_2E*100:.1f} %) — é o argumento da arquitetura de dois estágios,")
    print(f"   agora com um detetor que não pode ser envenenado por rótulos errados.")
    print("=" * 92)

    SAIDA.mkdir(parents=True, exist_ok=True)
    destino = SAIDA / "umaclasse_consolidado.csv"
    res.to_csv(destino, index=False)
    print(f"\nresultados em {destino}")


if __name__ == "__main__":
    main()
