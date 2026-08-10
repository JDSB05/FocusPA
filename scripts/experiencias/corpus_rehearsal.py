# -*- coding: utf-8 -*-
"""
corpus_rehearsal.py — treinar o OpTC POR CIMA do LMD sem apagar o LMD
=====================================================================

O PROBLEMA QUE RESOLVE (medido, ver CLAUDE.md)
-----------------------------------------------
Treinar o LoRA do OpTC a partir dos adaptadores do LMD (`treinar_lora.py --base lmd`)
é o desenho certo — de raiz dá AUC 0,4554 (acaso), a partir do LMD dá 0,81. MAS é
DESTRUTIVO: o LoRA do OpTC sobrescreve a representação e o modelo migrado cai para
F1 2,76 % no test split do LMD (esquecimento catastrófico, medido 2026-07-31). "Por
cima" hoje = apagar, não somar.

HIPÓTESE A TESTAR
-----------------
Se o base do LMD "sabe" o que é um ataque em geral e o LoRA do OpTC apaga esse saber
para ficar só com os ataques BARULHENTOS do OpTC, então preservar o base pode recuperar
os ataques SILENCIOSOS que hoje se perdem (recall do OpTC = 52 % no ponto de operação,
e os ataques perdidos parecem-se com benignos — nchar/gz iguais; medido 2026-08-02).

O MÉTODO: REHEARSAL (replay)
-----------------------------
A técnica canónica contra esquecimento catastrófico: durante a afinação no domínio novo,
intercalar uma fração de exemplos do domínio antigo. Aqui, misturar janelas do LMD no
corpus de treino do OpTC. NÃO altera o `treinar_lora.py` nem o `train.py` — só produz um
CSV de corpus diferente, que se passa em `--corpus`.

    janelas OpTC (treino_v2_cap150)  +  fração de janelas LMD (rehearsal)  ->  corpus novo
                                                              |
                             treinar_lora.py --base lmd --corpus <este CSV>

PORQUÊ SEM O RUÍDO attackrange (default)
----------------------------------------
Decisão 6 do projeto: os hosts attackrange são telemetria Splunk/DFSR rotulada como
ataque (Label 1) sem sinal real. Meter esses positivos no rehearsal reintroduziria o
atalho de ambiente que a experiência LOO provou custar ~0,16 de AUC em host novo. Por
omissão excluem-se; `--com-ruido` desativa a exclusão (para medir a diferença).

O TRADEOFF DA FRAÇÃO (por medir — é o que este script existe para varrer)
--------------------------------------------------------------------------
Pouco rehearsal -> continua a esquecer o LMD e talvez o sinal de ataque geral.
Muito rehearsal -> dilui o OpTC e o detetor fica pior no domínio que interessa.
Não há resposta teórica; corre-se 2-3 frações (ex.: 10 %, 30 %, 50 %) e mede-se com o
`eval_experimental.py` NOS DOIS conjuntos: OpTC (recall) e LMD (esquecimento).

USO
---
    python scripts/experiencias/corpus_rehearsal.py --n 980 --ratio-pos 0.5 \\
        --saida analises/migracao_optc_20260731/corpus/treino_rehearsal_30pct.csv

Depois:
    python migracao/treinar_lora.py --base lmd \\
        --corpus analises/migracao_optc_20260731/corpus/treino_rehearsal_30pct.csv \\
        --saida app/windows_dataset/resultados_optc_rehearsal_30

    # OpTC (recall no ponto de operacao) — comparar com os 52 % da baseline
    python scripts/modelo/eval_experimental.py --modelo resultados_optc_rehearsal_30 \\
        --teste analises/migracao_optc_20260731/avaliacao_cap150.csv

    # LMD (esquecimento) — deve subir muito acima dos 2,76 %
    python scripts/modelo/eval_experimental.py --modelo resultados_optc_rehearsal_30 \\
        --teste app/windows_dataset/test_lmd_split.csv

NÃO ESCREVE NADA a não ser o CSV de saída. Não toca no corpus OpTC, no LMD, nos
adaptadores nem na partição de teste.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
CORPUS_OPTC = RAIZ / "analises" / "migracao_optc_20260731" / "corpus" / "treino_v2_cap150.csv"
JANELAS_LMD = RAIZ / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
SEED = 42

# colunas mínimas que o train.py/CustomDataset lê
COLS = ["Content", "Label", "Computer", "origem"]


def amostrar_lmd(lmd: pd.DataFrame, n: int, ratio_pos: float, sem_ruido: bool):
    """Amostra n janelas do LMD, com ratio_pos de positivos, opcionalmente sem attackrange."""
    df = lmd.copy()
    df["Computer"] = df["Computer"].astype(str)
    if sem_ruido:
        antes = len(df)
        df = df[~df["Computer"].str.contains("attackrange", case=False, na=False)]
        print(f"   exclusão do ruído attackrange: {antes} -> {len(df)} janelas LMD elegíveis")

    n_pos = int(round(n * ratio_pos))
    n_neg = n - n_pos
    pos = df[df["Label"] == 1]
    neg = df[df["Label"] == 0]

    if len(pos) < n_pos:
        print(f"   [aviso] só há {len(pos)} positivos LMD elegíveis (<{n_pos}); uso todos.")
        n_pos = len(pos)
        n_neg = n - n_pos
    if len(neg) < n_neg:
        print(f"   [aviso] só há {len(neg)} negativos LMD elegíveis (<{n_neg}); uso todos.")
        n_neg = len(neg)

    sp = pos.sample(n=n_pos, random_state=SEED)
    sn = neg.sample(n=n_neg, random_state=SEED)
    print(f"   rehearsal LMD: {n_pos} ataque + {n_neg} normal "
          f"(hosts: {', '.join(sorted(pd.concat([sp, sn])['Computer'].unique()))})")
    out = pd.concat([sp, sn], ignore_index=True)
    out["origem"] = "lmd_rehearsal"
    return out[["Content", "Label", "Computer", "origem"]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--optc", default=str(CORPUS_OPTC), help="corpus de treino OpTC (cap150)")
    ap.add_argument("--lmd", default=str(JANELAS_LMD), help="janelas de treino do LMD")
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--n", type=int, default=None, help="nº absoluto de janelas LMD a misturar")
    grp.add_argument("--frac", type=float, default=0.30,
                     help="fração do corpus final que é LMD (default 0.30); ignorada se --n")
    ap.add_argument("--ratio-pos", type=float, default=0.5, dest="ratio_pos",
                    help="fração de positivos na amostra LMD (default 0.5)")
    ap.add_argument("--com-ruido", action="store_true", dest="com_ruido",
                    help="NÃO excluir os hosts attackrange (default: exclui, decisão 6)")
    ap.add_argument("--saida", required=True, help="CSV de corpus a criar")
    args = ap.parse_args()

    optc = pd.read_csv(args.optc)
    lmd = pd.read_csv(args.lmd)
    for c in ("Content", "Label"):
        if c not in optc.columns or c not in lmd.columns:
            sys.exit(f"[erro] falta a coluna '{c}' num dos corpora.")
    if "origem" not in optc.columns:
        optc["origem"] = "optc"
    optc = optc[[c for c in COLS if c in optc.columns]].copy()

    n_optc = len(optc)
    if args.n is not None:
        n_lmd = args.n
    else:
        # frac = n_lmd / (n_optc + n_lmd)  ->  n_lmd = frac/(1-frac) * n_optc
        f = min(max(args.frac, 0.0), 0.9)
        n_lmd = int(round(f / (1 - f) * n_optc))

    print("=" * 64)
    print(" CORPUS COM REHEARSAL LMD (OpTC sobre LMD, não-destrutivo)")
    print("=" * 64)
    print(f"   corpus OpTC : {n_optc} janelas "
          f"({int((optc.Label==0).sum())} normal / {int((optc.Label==1).sum())} ataque)")
    print(f"   rehearsal   : {n_lmd} janelas LMD "
          f"({'com' if args.com_ruido else 'sem'} ruído attackrange, ratio_pos={args.ratio_pos})")

    reh = amostrar_lmd(lmd, n_lmd, args.ratio_pos, sem_ruido=not args.com_ruido)

    corpus = pd.concat([optc, reh], ignore_index=True)
    corpus = corpus.sample(frac=1.0, random_state=SEED).reset_index(drop=True)

    frac_real = len(reh) / len(corpus)
    print("-" * 64)
    print(f"   corpus final: {len(corpus)} janelas "
          f"({int((corpus.Label==0).sum())} normal / {int((corpus.Label==1).sum())} ataque)")
    print(f"   fração LMD real: {frac_real*100:.1f} %")
    print(f"   por origem: {dict(corpus.origem.value_counts())}")

    saida = Path(args.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    corpus.to_csv(saida, index=False, encoding="utf-8")
    print(f"\n   escrito: {saida}")
    print("   próximo: treinar_lora.py --base lmd --corpus <este> --saida <pasta nova>")


if __name__ == "__main__":
    main()
