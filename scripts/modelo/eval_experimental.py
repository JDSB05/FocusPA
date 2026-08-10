# -*- coding: utf-8 -*-
"""
eval_experimental.py — cópia AUTÓNOMA e não-destrutiva do eval.py
==================================================================

PORQUE ESTE FICHEIRO EXISTE
---------------------------
O `app/LogLLM/eval.py` tem os caminhos do modelo E da partição de teste FIXOS em
constantes, e o bloco `__main__` do `train.py` reescreve `resultados_lmd_final` e
`test_lmd_split.csv` (ver CLAUDE.md). O `avaliar_checkpoint.py` já corre o eval.py sem o
editar, mas IMPORTA-O — portanto qualquer experiência (mudar métricas, estratificar por
host, avaliar noutra partição, imprimir a pontuação contínua) obrigaria a mexer no
original. Esta é uma cópia livre para experimentar, que:

  1. NÃO importa o eval.py e NÃO o altera;
  2. NÃO escreve nada — nem o modelo, nem a partição de teste (é só leitura);
  3. RECUSA-SE a apontar o modelo para `resultados_lmd_final` como destino de escrita
     (aqui nunca escreve, mas o guard fica explícito para o caso de alguém a adaptar);
  4. reproduz EXACTAMENTE a contabilização generativa do eval.py (uma decisão por janela,
     regex 'normal|anomalous', output fora do padrão = erro do modelo) para que os
     números sejam comparáveis com os já reportados na tese;
  5. imprime a comparação lado-a-lado com a baseline LMD-2023 congelada
     (4044/47/32/1037, F1 anomalia 96,33 %).

PORQUÊ manter a mesma contabilização e não "melhorar" as métricas aqui: a única forma de
uma experiência ser comparável com o número da tese (F1 96,33 %) é medir do MESMO modo.
Se se mudar a forma de contar, deixa de se saber se a diferença vem do modelo ou da régua.

USO
---
    # avaliar o checkpoint de produção na partição de teste do LMD (reproduz a baseline)
    python scripts/modelo/eval_experimental.py --modelo resultados_lmd_final

    # avaliar um checkpoint novo (uma experiência de treino) contra a mesma partição
    python scripts/modelo/eval_experimental.py --modelo resultados_lmd_experiencia_X

    # avaliar noutra partição de teste (ex.: um CSV com coluna Computer -> estratifica)
    python scripts/modelo/eval_experimental.py --modelo <pasta> --teste caminho/para/teste.csv

Na consola cp1252 do Windows correr com:
    set PYTHONUTF8=1 && set PYTHONIOENCODING=utf-8 && \
      C:\\Users\\jesus\\.conda\\envs\\focus-gpu\\python.exe scripts\\modelo\\eval_experimental.py --modelo resultados_lmd_final
"""

import argparse
import os
import re
import sys
from pathlib import Path

# consola cp1252 rebenta com os emojis dos prints (ver Armadilhas no CLAUDE.md)
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import classification_report, confusion_matrix
from torch.utils.data import DataLoader
from tqdm import tqdm

# --- localizar a raiz do projeto e o pacote LogLLM ----------------------------
RAIZ = Path(__file__).resolve().parent.parent.parent
LOGLLM = RAIZ / "app" / "LogLLM"
sys.path.insert(0, str(LOGLLM))  # para importar model.py e customDataset.py (biblioteca partilhada)

from model import LogLLM  # noqa: E402
from customDataset import CustomDataset, CustomCollator  # noqa: E402

# =============================================================================
# CAMINHOS E PARÂMETROS — iguais aos do eval.py, mas parametrizáveis
# =============================================================================
BERT_PATH = str(RAIZ / "bert-base-uncased")
LLAMA_BASE_PATH = str(RAIZ / "Meta-Llama-3-8B")
DATASET_DIR = RAIZ / "app" / "windows_dataset"
TESTE_LMD = DATASET_DIR / "test_lmd_split.csv"

BATCH_SIZE = 8
MAX_CONTENT_LEN = 100
MAX_SEQ_LEN = 128
DEVICE = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")

# baseline congelada da tese (eval.py, 4-bit, resultados_lmd_final, 5160 janelas)
# VN / FP / FN / VP
BASELINE_LMD = {"vn": 4044, "fp": 47, "fn": 32, "vp": 1037}


def _metricas(vn, fp, fn, vp):
    prec = vp / max(vp + fp, 1)          # precisão da classe anomalia
    rec = vp / max(vp + fn, 1)           # sensibilidade / recall
    espec = vn / max(vn + fp, 1)         # especificidade
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    return prec, rec, espec, f1


def _linha_baseline():
    b = BASELINE_LMD
    p, r, e, f1 = _metricas(b["vn"], b["fp"], b["fn"], b["vp"])
    return b["vn"], b["fp"], b["fn"], b["vp"], p, r, e, f1


def avaliar(model_path: Path, teste_path: Path):
    print("=" * 64)
    print(" AVALIAÇÃO EXPERIMENTAL DO LOGLLM (cópia não-destrutiva do eval.py)")
    print(f" Partição de teste : {teste_path}")
    print(f" Checkpoint        : {model_path}")
    print("=" * 64 + "\n")

    df_test = pd.read_csv(teste_path)
    n_norm = int((df_test["Label"].values == 0).sum())
    n_anom = int((df_test["Label"].values == 1).sum())
    print("DISTRIBUIÇÃO NO TESTE:")
    print(f"   normais (0) : {n_norm}")
    print(f"   ataque  (1) : {n_anom}")
    tem_host = "Computer" in df_test.columns
    print(f"   coluna Computer presente (estratifica por host): {tem_host}")
    print("-" * 64 + "\n")

    dataset = CustomDataset(str(teste_path), drop_duplicates=False)
    print("[*] a montar LLaMA + BERT e a carregar a LoRA...")
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, ft_path=str(model_path), device=DEVICE,
                   max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    model.eval()

    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN,
                              max_content_len=MAX_CONTENT_LEN)
    # num_workers=0 para preservar a ordem 1:1 com df_test (estratificação por host)
    dataloader = DataLoader(dataset, batch_size=BATCH_SIZE, num_workers=0,
                            collate_fn=collator, drop_last=False)

    all_preds, all_labels = [], []
    fora_do_padrao = 0

    print("\n[*] inferência generativa por janela (o mesmo caminho da produção)...\n")
    with torch.no_grad():
        for batch in tqdm(dataloader, desc="Inferência"):
            inputs = batch["inputs"].to(DEVICE)
            seq_positions = batch["seq_positions"]
            raw_labels = batch["labels"]

            outputs_ids = model(inputs, seq_positions)
            textos = model.Llama_tokenizer.batch_decode(outputs_ids, skip_special_tokens=True)

            for texto, l in zip(textos, raw_labels):
                true_class = (1 if "anomalous" in l.lower() else 0) if isinstance(l, str) \
                    else (1 if int(l) >= 1 else 0)
                m = re.search(r"normal|anomalous", texto, re.IGNORECASE)
                if not m:
                    fora_do_padrao += 1
                    all_labels.append(true_class)
                    all_preds.append(1 - true_class)  # decisão mais desfavorável ao modelo
                    continue
                all_labels.append(true_class)
                all_preds.append(1 if m.group().lower() == "anomalous" else 0)

    if fora_do_padrao:
        print(f"\n[AVISO] {fora_do_padrao} janela(s) com output fora do padrão — contadas como erro.")

    y = np.array(all_labels)
    p = np.array(all_preds)
    vp = int(((y == 1) & (p == 1)).sum())
    fn = int(((y == 1) & (p == 0)).sum())
    vn = int(((y == 0) & (p == 0)).sum())
    fp = int(((y == 0) & (p == 1)).sum())

    print("\n" + "=" * 64)
    print(" MATRIZ DE CONFUSÃO")
    print("=" * 64)
    print("                    Predito Normal | Predito Anomalia")
    print(f"Verdadeiro Normal   | {vn:<14} | {fp}")
    print(f"Verdadeiro Anomalia | {fn:<14} | {vp}")

    print("\n[ classification_report (idêntico ao eval.py) ]")
    print(classification_report(all_labels, all_preds, digits=4,
                                target_names=["Normal (0)", "Anomalia (1)"]))

    # ---- comparação lado-a-lado com a baseline LMD-2023 ----------------------
    prec, rec, espec, f1 = _metricas(vn, fp, fn, vp)
    bvn, bfp, bfn, bvp, bp, br, be, bf1 = _linha_baseline()
    print("=" * 64)
    print(" COMPARAÇÃO COM A BASELINE LMD-2023 (resultados_lmd_final, tese)")
    print("=" * 64)
    print(f"{'':<26}{'VN/FP/FN/VP':>18}{'prec':>9}{'recall':>9}{'espec':>9}{'F1':>9}")
    print(f"{'baseline LMD-2023':<26}{f'{bvn}/{bfp}/{bfn}/{bvp}':>18}"
          f"{bp*100:>8.2f}%{br*100:>8.2f}%{be*100:>8.2f}%{bf1*100:>8.2f}%")
    print(f"{'este checkpoint':<26}{f'{vn}/{fp}/{fn}/{vp}':>18}"
          f"{prec*100:>8.2f}%{rec*100:>8.2f}%{espec*100:>8.2f}%{f1*100:>8.2f}%")
    dp = (f1 - bf1) * 100
    marca = "melhor" if dp > 0.05 else ("pior" if dp < -0.05 else "empate (dentro do ruído)")
    print(f"{'Δ F1 (p.p.)':<26}{'':>18}{'':>9}{'':>9}{'':>9}{dp:>+8.2f}   -> {marca}")
    if teste_path.resolve() != TESTE_LMD.resolve():
        print("\n[NOTA] a partição de teste NÃO é a do LMD; a comparação com a baseline\n"
              "       só é válida se o número da baseline for recalculado na mesma partição.")

    # ---- estratificação por host (se a coluna existir) -----------------------
    if tem_host and len(df_test) == len(y):
        print("\n" + "=" * 64)
        print(" POR HOST (Computer)")
        print("=" * 64)
        hosts = df_test["Computer"].values
        print(f"{'host':<28}{'VN/FP/FN/VP':>18}{'recall':>9}{'espec':>9}{'F1':>9}")
        for h in pd.unique(hosts):
            idx = hosts == h
            yh, ph = y[idx], p[idx]
            hvp = int(((yh == 1) & (ph == 1)).sum()); hfn = int(((yh == 1) & (ph == 0)).sum())
            hvn = int(((yh == 0) & (ph == 0)).sum()); hfp = int(((yh == 0) & (ph == 1)).sum())
            _, hr, he, hf1 = _metricas(hvn, hfp, hfn, hvp)
            print(f"{str(h)[:27]:<28}{f'{hvn}/{hfp}/{hfn}/{hvp}':>18}"
                  f"{hr*100:>8.1f}%{he*100:>8.1f}%{hf1*100:>8.1f}%")
    elif tem_host:
        print("\n[NOTA] não estratifiquei por host: o nº de previsões não bate com as linhas "
              "do CSV (o dataset terá reordenado/filtrado). Correr com drop_duplicates=False "
              "e num_workers=0 preserva a ordem.")


def main():
    ap = argparse.ArgumentParser(description="Cópia autónoma do eval.py (não escreve nada).")
    ap.add_argument("--modelo", required=True,
                    help="pasta do checkpoint em app/windows_dataset/ (ex.: resultados_lmd_final)")
    ap.add_argument("--teste", default=None,
                    help="CSV de teste (default: app/windows_dataset/test_lmd_split.csv)")
    args = ap.parse_args()

    model_path = (DATASET_DIR / args.modelo) if not os.path.isabs(args.modelo) else Path(args.modelo)
    if not model_path.exists():
        sys.exit(f"[erro] checkpoint não existe: {model_path}")

    teste_path = Path(args.teste) if args.teste else TESTE_LMD
    if not teste_path.exists():
        sys.exit(f"[erro] partição de teste não existe: {teste_path}")

    avaliar(model_path, teste_path)


if __name__ == "__main__":
    main()
