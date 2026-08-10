# -*- coding: utf-8 -*-
"""
experimento_rehearsal.py — orquestra o teste de "OpTC sobre LMD sem apagar o LMD"
=================================================================================

UM COMANDO, tudo automático, na tua máquina. Cada passo grava os resultados na pasta
partilhada (analises/rehearsal/), para depois serem interpretados sem GPU.

O QUE FAZ, POR ORDEM
--------------------
  0. PROBE (barato, ~minutos): pontua o base do LMD (resultados_lmd_final) nas janelas
     do OpTC. Responde à pergunta que decide tudo: o base do LMD já separa os ataques
     do OpTC? Se sim, preservar o base (rehearsal) tem margem para subir o recall; se
     colapsar, o teto é de representação. Corre com --so-probe para ficar só por aqui.

  Para cada fração de rehearsal (default 0.10, 0.30, 0.50):
    1. constrói o corpus (corpus_rehearsal.py) — OpTC + fração de janelas LMD limpas
    2. treina o LoRA POR CIMA do LMD (treinar_lora.py --base lmd) para pasta nova
    3. pontua o modelo no OpTC (recall) e no LMD (esquecimento) -> 2 CSV de margem
    4. corre também o eval generativo (eval_experimental.py) nos dois -> log legível

RESULTADO
---------
Tudo em analises/rehearsal/: margem_*.csv (para eu computar AUC/recall/piso/esquecimento),
eval_*.txt (matrizes de confusão legíveis) e MANIFESto.md a mapear cada ficheiro.

PRÉ-VOO (importante — ver Armadilhas no CLAUDE.md)
--------------------------------------------------
  - Daemon DESLIGADO (o treinar_lora recusa-se se estiver a correr).
  - Ollama a NÃO segurar a VRAM: o llama-server respawna com keep_alive:0. Se acabaste
    de correr RCA, mata `ollama.exe` + `ollama app.exe` + `llama-server.exe` antes.
  - Correr da RAIZ do projeto, com o python do env focus-gpu.

É RETOMÁVEL: salta passos cujo output já existe (checkpoint com adaptador, CSV de margem),
a não ser que se passe --refazer.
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
SAIDA = RAIZ / "analises" / "rehearsal"

TESTE_OPTC = RAIZ / "analises" / "migracao_optc_20260731" / "avaliacao_cap150.csv"
TESTE_LMD = DATASET_DIR / "test_lmd_split.csv"
BASE_LMD = "resultados_lmd_final"

PY = sys.executable  # o mesmo python que lançou isto (env focus-gpu)


def correr(cmd, log=None):
    """Corre um subprocesso, streaming para consola e (opcional) para um ficheiro."""
    print("\n$ " + " ".join(str(c) for c in cmd), flush=True)
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    if log is None:
        r = subprocess.run([str(c) for c in cmd], cwd=str(RAIZ), env=env)
    else:
        with open(log, "w", encoding="utf-8") as f:
            r = subprocess.run([str(c) for c in cmd], cwd=str(RAIZ), env=env,
                               stdout=f, stderr=subprocess.STDOUT)
        # eco das últimas linhas para a consola
        tail = Path(log).read_text(encoding="utf-8", errors="replace").splitlines()[-12:]
        print("\n".join(tail))
    if r.returncode != 0:
        sys.exit(f"[erro] falhou (codigo {r.returncode}): {' '.join(str(c) for c in cmd)}")


def checkpoint_existe(pasta: Path) -> bool:
    return pasta.exists() and any(pasta.iterdir())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fracs", default="0.10,0.30,0.50",
                    help="frações de rehearsal separadas por vírgula (default 0.10,0.30,0.50)")
    ap.add_argument("--ratio-pos", type=float, default=0.5, dest="ratio_pos")
    ap.add_argument("--so-probe", action="store_true", dest="so_probe",
                    help="corre só o probe (base LMD no OpTC) e pára")
    ap.add_argument("--refazer", action="store_true", help="refaz mesmo que o output exista")
    ap.add_argument("--forcar-gpu", action="store_true", dest="forcar")
    args = ap.parse_args()

    SAIDA.mkdir(parents=True, exist_ok=True)
    fracs = [float(x) for x in args.fracs.split(",") if x.strip()]
    t_ini = time.time()

    pont = EXP / "pontuar_checkpoint.py"
    corpus_py = EXP / "corpus_rehearsal.py"
    treino_py = RAIZ / "migracao" / "treinar_lora.py"
    evalx = RAIZ / "scripts" / "modelo" / "eval_experimental.py"

    manifest = ["# Experimento rehearsal — mapa dos ficheiros\n",
                f"gerado: {time.strftime('%Y-%m-%d %H:%M')}\n",
                f"frações: {fracs} | ratio_pos={args.ratio_pos}\n\n"]

    # ---- 0. PROBE -----------------------------------------------------------
    probe_csv = SAIDA / "margem_base_lmd_em_optc.csv"
    print("\n" + "=" * 70)
    print(" PASSO 0 — PROBE: o base do LMD separa os ataques do OpTC?")
    print("=" * 70)
    if args.refazer or not probe_csv.exists():
        correr([PY, pont, "--modelo", BASE_LMD, "--teste", TESTE_OPTC, "--saida", probe_csv])
    else:
        print(f"   (existe, salto) {probe_csv}")
    manifest.append(f"- `margem_base_lmd_em_optc.csv` — probe: margem do base LMD nas janelas OpTC\n")

    if args.so_probe:
        (SAIDA / "MANIFESTO.md").write_text("".join(manifest), encoding="utf-8")
        print("\n[--so-probe] parei no probe. Envia-me o margem_base_lmd_em_optc.csv para eu ler.")
        return

    # ---- 1..3 por fração ----------------------------------------------------
    for f in fracs:
        pct = int(round(f * 100))
        print("\n" + "=" * 70)
        print(f" FRAÇÃO {pct}% DE REHEARSAL")
        print("=" * 70)
        corpus = SAIDA / f"corpus_reh_{pct}.csv"
        modelo = f"resultados_optc_reh_{pct}"
        pasta_modelo = DATASET_DIR / modelo

        # 1. corpus
        if args.refazer or not corpus.exists():
            correr([PY, corpus_py, "--frac", f, "--ratio-pos", args.ratio_pos, "--saida", corpus])
        else:
            print(f"   (corpus existe, salto) {corpus}")

        # 2. treino por cima do LMD
        if args.refazer or not checkpoint_existe(pasta_modelo):
            cmd = [PY, treino_py, "--base", "lmd", "--corpus", corpus, "--saida", pasta_modelo]
            if args.forcar:
                cmd.append("--forcar-gpu")
            correr(cmd, log=SAIDA / f"treino_reh_{pct}.log")
        else:
            print(f"   (checkpoint existe, salto) {pasta_modelo}")

        # 3. pontuação nos dois domínios
        m_optc = SAIDA / f"margem_reh{pct}_em_optc.csv"
        m_lmd = SAIDA / f"margem_reh{pct}_em_lmd.csv"
        if args.refazer or not m_optc.exists():
            correr([PY, pont, "--modelo", modelo, "--teste", TESTE_OPTC, "--saida", m_optc])
        if args.refazer or not m_lmd.exists():
            correr([PY, pont, "--modelo", modelo, "--teste", TESTE_LMD, "--saida", m_lmd])

        # 4. eval generativo legível (opcional, para leitura humana)
        correr([PY, evalx, "--modelo", modelo, "--teste", TESTE_OPTC],
               log=SAIDA / f"eval_reh{pct}_optc.txt")
        correr([PY, evalx, "--modelo", modelo, "--teste", TESTE_LMD],
               log=SAIDA / f"eval_reh{pct}_lmd.txt")

        manifest += [
            f"- `corpus_reh_{pct}.csv` — corpus OpTC + {pct}% janelas LMD (rehearsal)\n",
            f"- `margem_reh{pct}_em_optc.csv` — margem do modelo {pct}% no OpTC (recall)\n",
            f"- `margem_reh{pct}_em_lmd.csv` — margem do modelo {pct}% no LMD (esquecimento)\n",
            f"- `eval_reh{pct}_optc.txt` / `eval_reh{pct}_lmd.txt` — matrizes de confusão\n",
            f"- `treino_reh_{pct}.log` — log do treino\n",
        ]

    (SAIDA / "MANIFESTO.md").write_text("".join(manifest), encoding="utf-8")
    print("\n" + "=" * 70)
    print(f" CONCLUÍDO em {(time.time()-t_ini)/60:.1f} min — tudo em {SAIDA}")
    print(" Envia-me a pasta analises/rehearsal/ (os margem_*.csv) para eu interpretar.")
    print("=" * 70)


if __name__ == "__main__":
    main()
