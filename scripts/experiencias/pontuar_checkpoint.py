# -*- coding: utf-8 -*-
"""
pontuar_checkpoint.py — margem de logits de QUALQUER checkpoint em QUALQUER CSV
==============================================================================

PORQUE ESTE SCRIPT EXISTE
-------------------------
O caminho generativo (eval.py / eval_experimental.py) faz argmax e deita fora a
pontuação — só diz 'normal'/'anomalous'. Para decidir se um detetor SEPARA os ataques
(e não só onde caiu o corte do argmax) é preciso a MARGEM `logit(anomalous) - logit(normal)`
por janela. É a mesma régua do `auc_loo.py` e do método do piso trivial da tese.

Este script corre uma passagem do modelo e GRAVA a margem por janela num CSV, junto com
as colunas originais (Computer, Label, nchar, gz, ...). Não faz o argmax, não altera nada
do pipeline, e a análise pesada (AUC efetiva, piso trivial, emparelhamento por comprimento)
faz-se depois SOBRE o CSV, sem GPU.

Reutiliza `pontuar`, `metricas` e `ids_dos_veredictos` do `auc_loo.py` — não há segunda
implementação da pontuação.

DOIS USOS
---------
  1) PROBE — o base do LMD tem sinal nos ataques do OpTC?
       python scripts/experiencias/pontuar_checkpoint.py \\
         --modelo resultados_lmd_final \\
         --teste analises/migracao_optc_20260731/avaliacao_cap150.csv \\
         --saida analises/rehearsal/margem_base_lmd_em_optc.csv

  2) AVALIAÇÃO de um modelo de rehearsal, nos dois domínios:
       python scripts/experiencias/pontuar_checkpoint.py --modelo resultados_optc_reh_30 \\
         --teste analises/migracao_optc_20260731/avaliacao_cap150.csv \\
         --saida analises/rehearsal/margem_reh30_em_optc.csv
       python scripts/experiencias/pontuar_checkpoint.py --modelo resultados_optc_reh_30 \\
         --teste app/windows_dataset/test_lmd_split.csv \\
         --saida analises/rehearsal/margem_reh30_em_lmd.csv

Correr com PYTHONUTF8=1 na consola cp1252.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch.utils.data import DataLoader
from tqdm import tqdm

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(RAIZ / "app" / "LogLLM"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from customDataset import CustomDataset, CustomCollator  # noqa: E402
from model import LogLLM  # noqa: E402
# reutiliza a MESMA pontuação da tese
from auc_loo import pontuar, metricas, ids_dos_veredictos, BERT_PATH, LLAMA_BASE_PATH  # noqa: E402

DATASET_DIR = RAIZ / "app" / "windows_dataset"
BATCH_SIZE = 8
MAX_CONTENT_LEN = 100
MAX_SEQ_LEN = 128
DEVICE = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")


def auc_ef(y, s):
    a = metricas(np.asarray(y), np.asarray(s))
    return None if a is None else max(a, 1 - a)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modelo", required=True, help="pasta do checkpoint em app/windows_dataset/")
    ap.add_argument("--teste", required=True, help="CSV com Content + Label (e Computer/nchar/gz se houver)")
    ap.add_argument("--saida", required=True, help="CSV de saída com a coluna margem")
    args = ap.parse_args()

    modelo = (DATASET_DIR / args.modelo) if not Path(args.modelo).is_absolute() else Path(args.modelo)
    if not modelo.exists():
        sys.exit(f"[erro] checkpoint não existe: {modelo}")
    teste = Path(args.teste)
    if not teste.exists():
        sys.exit(f"[erro] teste não existe: {teste}")

    df = pd.read_csv(teste)
    if "Content" not in df.columns or "Label" not in df.columns:
        sys.exit("[erro] o CSV de teste precisa de colunas Content e Label")
    print(f"[*] {teste.name}: {len(df)} janelas "
          f"({int((df.Label==0).sum())} normal / {int((df.Label==1).sum())} ataque)")

    # CustomDataset com drop_duplicates=False + num_workers=0 preserva a ordem 1:1 com df
    dataset = CustomDataset(str(teste), drop_duplicates=False)
    print(f"[*] a carregar {args.modelo} ...", flush=True)
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, ft_path=str(modelo), device=DEVICE,
                   is_train_mode=False, max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    model.eval()
    id_n, id_a = ids_dos_veredictos(model)

    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN,
                              max_content_len=MAX_CONTENT_LEN)
    dl = DataLoader(dataset, batch_size=BATCH_SIZE, num_workers=0, collate_fn=collator, drop_last=False)

    margens = []
    for lote in tqdm(dl, desc="pontuar"):
        inputs = {k: v.to(DEVICE) for k, v in lote["inputs"].items()}
        margens.append(pontuar(model, inputs, lote["seq_positions"], id_n, id_a))
    margem = np.concatenate(margens)

    if len(margem) != len(df):
        print(f"[AVISO] margens={len(margem)} != linhas={len(df)}; a alinhar pelo mínimo.")
    n = min(len(margem), len(df))
    out = df.iloc[:n].copy()
    out["margem"] = margem[:n]

    saida = Path(args.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(saida, index=False, encoding="utf-8")
    print(f"\n[*] escrito: {saida}")

    # --- leitura rápida (o detalhe faço-o depois sobre o CSV) ---
    y = out.Label.values
    print("\n== AUC efetiva da MARGEM (leitura rápida) ==")
    ag = auc_ef(y, out.margem.values)
    print(f"   global: {ag:.4f}" if ag else "   global: (só uma classe)")
    if "gz" in out.columns:
        # piso trivial precisa de direção; aqui só a AUC efetiva de cada trivial
        gzf = auc_ef(y, out.gz.values)
        print(f"   piso gz  (efetiva): {gzf:.4f}" if gzf else "")
    if "nchar" in out.columns:
        ncf = auc_ef(y, out.nchar.values)
        print(f"   piso nchar (efetiva): {ncf:.4f}" if ncf else "")
    if "Computer" in out.columns:
        print("\n   por host (AUC efetiva da margem | recall no ponto margem>0):")
        for h, g in out.groupby("Computer"):
            a = auc_ef(g.Label.values, g.margem.values)
            rec = ((g.margem > 0) & (g.Label == 1)).sum() / max((g.Label == 1).sum(), 1)
            print(f"      {str(h)[:24]:<24} AUC={a:.4f} | recall={rec*100:5.1f}%" if a
                  else f"      {str(h)[:24]:<24} (só uma classe)")
    print("\n[nota] a análise definitiva (piso = MÁX sobre triviais, emparelhamento por "
          "comprimento, bootstrap) faz-se sobre este CSV, sem GPU.")


if __name__ == "__main__":
    main()
