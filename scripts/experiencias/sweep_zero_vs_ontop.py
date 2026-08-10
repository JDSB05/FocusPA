# -*- coding: utf-8 -*-
"""
sweep_zero_vs_ontop.py — do-zero vs por-cima-do-LMD, com várias sementes
========================================================================

PORQUÊ
------
A corrida única deu do-zero 0,792 vs on-top 0,834 no OpTC — diferença de 0,04, dentro do
que a semente pode explicar (o teste de reprodutibilidade do LMD viu variação por
não-determinismo dos kernels CUDA). Para decidir se o on-top é MESMO melhor ou é ruído,
treina-se N sementes de cada e compara-se com bootstrap emparelhado (a análise faço-a eu
sobre os CSV, sem GPU).

O QUE FAZ (na tua máquina; um comando)
--------------------------------------
Para cada base em {zero, lmd} e cada semente:
  1. treina para pasta nova  resultados_optc_cap150_<base>_s<semente>
     (treinar_lora.py --seed; sem semente o train.py mantinha 42 — nada do original muda)
  2. pontua no OpTC          analises/rehearsal/sweep/margem_<base>_s<semente>.csv

É RETOMÁVEL: salta o que já existe. Pré-voo: daemon desligado, Ollama sem segurar VRAM.

    python scripts/experiencias/sweep_zero_vs_ontop.py --seeds 1,2,3

No fim, envia-me a pasta analises/rehearsal/sweep/ que eu faço o bootstrap emparelhado.
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
EXP = Path(__file__).resolve().parent
DATASET_DIR = RAIZ / "app" / "windows_dataset"
SWEEP = RAIZ / "analises" / "rehearsal" / "sweep"
CORPUS = RAIZ / "analises" / "migracao_optc_20260731" / "corpus" / "treino_v2_cap150.csv"
TESTE = RAIZ / "analises" / "migracao_optc_20260731" / "avaliacao_cap150.csv"
PY = sys.executable


def correr(cmd, log=None):
    print("\n$ " + " ".join(str(c) for c in cmd), flush=True)
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    if log is None:
        r = subprocess.run([str(c) for c in cmd], cwd=str(RAIZ), env=env)
    else:
        with open(log, "w", encoding="utf-8") as f:
            r = subprocess.run([str(c) for c in cmd], cwd=str(RAIZ), env=env,
                               stdout=f, stderr=subprocess.STDOUT)
        print("\n".join(Path(log).read_text(encoding="utf-8", errors="replace").splitlines()[-8:]))
    if r.returncode != 0:
        sys.exit(f"[erro] falhou ({r.returncode}): {' '.join(str(c) for c in cmd)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="1,2,3")
    ap.add_argument("--bases", default="zero,lmd")
    ap.add_argument("--corpus", default=str(CORPUS))
    ap.add_argument("--refazer", action="store_true")
    args = ap.parse_args()

    SWEEP.mkdir(parents=True, exist_ok=True)
    seeds = [int(s) for s in args.seeds.split(",") if s.strip()]
    bases = [b.strip() for b in args.bases.split(",") if b.strip()]
    treino_py = RAIZ / "migracao" / "treinar_lora.py"
    pont = EXP / "pontuar_checkpoint.py"
    t0 = time.time()

    for base in bases:
        for s in seeds:
            modelo = f"resultados_optc_cap150_{base}_s{s}"
            pasta = DATASET_DIR / modelo
            margem = SWEEP / f"margem_{base}_s{s}.csv"
            print("\n" + "=" * 66)
            print(f" BASE={base}  SEMENTE={s}")
            print("=" * 66)
            if args.refazer or not (pasta.exists() and any(pasta.iterdir())):
                correr([PY, treino_py, "--base", base, "--seed", s,
                        "--corpus", args.corpus, "--saida", pasta],
                       log=SWEEP / f"treino_{base}_s{s}.log")
            else:
                print(f"   (checkpoint existe, salto) {pasta}")
            if args.refazer or not margem.exists():
                correr([PY, pont, "--modelo", modelo, "--teste", TESTE, "--saida", margem])
            else:
                print(f"   (margem existe, salto) {margem}")

    print("\n" + "=" * 66)
    print(f" CONCLUÍDO em {(time.time()-t0)/60:.1f} min — CSVs em {SWEEP}")
    print(" Envia-me analises/rehearsal/sweep/ para o bootstrap emparelhado.")
    print("=" * 66)


if __name__ == "__main__":
    main()
