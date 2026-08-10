"""
controlo_trivial.py — o que uma estatística SEM MODELO já consegue
==================================================================

PORQUÊ ESTE SCRIPT EXISTE
-------------------------
Descoberto em 2026-07-28 ao corrigir o score de MLM (relatório §2.3): a **razão de
compressão gzip** de uma janela — bits comprimidos por caráter, calculada em
microssegundos, sem treino, sem vocabulário, sem GPU — separa ataque de benigno
melhor do que qualquer modelo medido neste projeto.

Isto obriga a uma regra de método, ao mesmo estilo do controlo negativo que o
`auditar_fp_rca.py` já imprime: **nenhuma AUC de modelo é reportável sem a AUC destes
controlos ao lado, nas mesmas janelas.** Um modelo que não bata uma linha de gzip não
está a contribuir nada.

AS ESTATÍSTICAS E O QUE CADA UMA MEDE
--------------------------------------
  razao_gzip   bits comprimidos / caráter. Mede DIVERSIDADE LEXICAL: telemetria de
               rotina repete os mesmos caminhos e comprime muito; atividade de ataque
               introduz cadeias novas e comprime mal.
  bits_gzip    o mesmo sem normalizar (confunde-se com o tamanho da janela).
  n_chars      tamanho bruto. Controlo do controlo: se isto sozinho discrimina, o
               sinal é do tamanho da janela e não do conteúdo.
  frac_dist    eventos distintos / eventos. Mede REPETIÇÃO exata (rajadas).
  n_eventids   quantos EventID diferentes ocorrem na janela.
  dominancia   fração do EventID mais frequente.
  entropia     entropia de Shannon dos carateres (aproximação barata da compressão).

PORQUE NÃO SÃO UM DETETOR (e é preciso dizê-lo assim na tese)
--------------------------------------------------------------
São medidas de *forma* da janela, não de *semântica*. Não dizem que ataque é, não
localizam a causa-raiz, não alimentam o 2.º estágio com nada. Servem para duas coisas:
(1) ser o piso que qualquer modelo tem de bater; (2) diagnosticar quando o "sinal" que
um modelo aprendeu é apenas forma. A estabilidade entre anfitriões é o que decide se
são também uma linha de base honesta ou um artefacto de um anfitrião.

Uso:  python scripts/experiencias/controlo_trivial.py
"""

import gzip
import math
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
FONTES = [("teste", RAIZ / "app" / "windows_dataset" / "test_lmd_split.csv"),
          ("treino", RAIZ / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv")]
SAIDA = RAIZ / "logs" / "ablacao"
SEP = ";-;"
MIN_POR_CLASSE = 2      # abaixo disto a AUC não tem significado


def auc(y, s):
    y, s = np.asarray(y, int), np.asarray(s, float)
    pos, neg = (y == 1).sum(), (y == 0).sum()
    if pos < MIN_POR_CLASSE or neg < MIN_POR_CLASSE:
        return float("nan")
    ordem = np.argsort(s, kind="mergesort")
    r = np.empty(len(s), float)
    r[ordem] = np.arange(1, len(s) + 1)
    vals, inv, cont = np.unique(s, return_inverse=True, return_counts=True)
    soma = np.zeros(len(vals))
    np.add.at(soma, inv, r)
    r = (soma / cont)[inv]
    return (r[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg)


def estatisticas(conteudo):
    """Todas as estatísticas triviais de uma janela, numa só passagem pelo texto."""
    t = str(conteudo)
    evs = [e.strip() for e in t.split(SEP) if e.strip()]
    n_ev = max(len(evs), 1)
    bits = 8.0 * len(gzip.compress(t.encode("utf-8"), 9))
    n_ch = max(len(t), 1)
    ids = re.findall(r"EventID (\d+)", t)
    cont = Counter(ids)
    freq = Counter(t)
    entropia = -sum((c / n_ch) * math.log2(c / n_ch) for c in freq.values())
    return {
        "razao_gzip": bits / n_ch,
        "bits_gzip": bits,
        "n_chars": float(n_ch),
        "frac_dist": len(set(evs)) / n_ev,
        "n_eventids": float(len(cont)),
        "dominancia": (cont.most_common(1)[0][1] / len(ids)) if ids else 0.0,
        "entropia": entropia,
    }


def main():
    nomes = list(estatisticas("EventID 1 | Image x").keys())
    linhas = []

    for particao, caminho in FONTES:
        if not caminho.exists():
            print(f"[aviso] {caminho} não existe — ignorado")
            continue
        df = pd.read_csv(caminho, usecols=["Content", "Label", "Computer"])
        for host, g in df.groupby("Computer"):
            y = g["Label"].values.astype(int)
            if min((y == 0).sum(), (y == 1).sum()) < MIN_POR_CLASSE:
                continue
            est = pd.DataFrame([estatisticas(c) for c in g["Content"]])
            reg = {"particao": particao, "anfitriao": host, "n": len(g),
                   "benignas": int((y == 0).sum()), "ataque": int((y == 1).sum())}
            reg.update({k: auc(y, est[k].values) for k in nomes})
            linhas.append(reg)

    res = pd.DataFrame(linhas)

    print("=" * 96)
    print(" CONTROLO TRIVIAL — AUC de estatísticas calculadas sem modelo nenhum")
    print("=" * 96)
    print("   (AUC < 0,5 significa que o sinal existe na direção contrária;")
    print("    o que interessa é o afastamento de 0,5 e se a DIREÇÃO se mantém)\n")
    cab = f"   {'partição':<9}{'anfitrião':<34}{'ben/atq':>10}"
    print(cab + "".join(f"{n:>12}" for n in nomes))
    for _, r in res.iterrows():
        print(f"   {r['particao']:<9}{r['anfitriao']:<34}"
              f"{str(int(r['benignas']))+'/'+str(int(r['ataque'])):>10}"
              + "".join(f"{r[n]:>12.3f}" for n in nomes))

    print("\n" + "=" * 96)
    print(" ESTABILIDADE — a mesma estatística serve em todos os anfitriões?")
    print("=" * 96)
    print(f"   {'estatística':<14}{'AUC efetiva (mín–máx)':>26}{'direção consistente?':>24}")
    ordenadas = []
    for n in nomes:
        v = res[n].dropna().values
        if not len(v):
            continue
        efetiva = np.maximum(v, 1 - v)          # AUC com o sinal certo
        consistente = bool((v > 0.5).all() or (v < 0.5).all())
        ordenadas.append((efetiva.min(), n, efetiva, consistente))
        print(f"   {n:<14}{f'{efetiva.min():.3f} – {efetiva.max():.3f}':>26}"
              f"{('SIM' if consistente else 'NÃO'):>24}")

    ordenadas.sort(reverse=True)
    piso, melhor, ef, cons = ordenadas[0]
    print("\n" + "=" * 96)
    print(" PISO A BATER")
    print("=" * 96)
    print(f"   Melhor controlo trivial: {melhor}  —  AUC ≥ {piso:.3f} em TODOS os")
    print(f"   anfitriões medidos ({'direção consistente' if cons else 'DIREÇÃO INCONSISTENTE'}).")
    print()
    print("   Comparação com o que já foi medido nas 165 janelas do WINDOWS10EVAL:")
    for rot, v in (("LogLLM LOO (host novo)", 0.4984), ("LogLLM LOO sem ruído", 0.6617),
                   ("LogLLM produção (host visto)", 0.7779), ("MLM invertido", 0.8100),
                   ("uma classe TF-IDF + IsolationForest", 0.9255)):
        w10 = res[(res["anfitriao"].str.startswith("WINDOWS10EVAL")) &
                  (res["particao"] == "teste")]
        alvo = float(w10[melhor].iloc[0]) if len(w10) else float("nan")
        alvo = max(alvo, 1 - alvo)
        marca = "abaixo do controlo trivial" if v < alvo else "acima do controlo trivial"
        print(f"      {rot:<38} {v:.4f}   {marca}")
    print()
    print("   REGRA DE MÉTODO: reportar sempre estes números ao lado dos do modelo.")
    print("   Um modelo que não os bata não está a contribuir representação nenhuma —")
    print("   está a redescobrir a forma da janela.")
    print("=" * 96)

    SAIDA.mkdir(parents=True, exist_ok=True)
    destino = SAIDA / "controlo_trivial.csv"
    res.to_csv(destino, index=False)
    print(f"\nresultados em {destino}")


if __name__ == "__main__":
    main()
