# -*- coding: utf-8 -*-
"""
Leave-one-host-out do LogLLM — protocolo justo vs Random Forest (CLAUDE.md, tarefa 4
de 18/07/2026). Treina a LoRA SEM o host indicado e avalia nas janelas de teste desse
host (test_lmd_split.csv filtrado). Não toca em resultados_lmd_final nem no
test_lmd_split.csv de produção.

Uso:  python train_loo.py   (host excluído definido em HOST_EXCLUIDO)
"""
import sys
sys.stdout.reconfigure(encoding="utf-8")

import os
import re
import gc
import random
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch.utils.data import DataLoader
from sklearn.metrics import classification_report, confusion_matrix

from model import LogLLM
from customDataset import CustomDataset, CustomCollator, BalancedSampler
from train import (
    simular_ambiente_real_soc, trainModel,
    BERT_PATH, LLAMA_BASE_PATH, DATA_TRAIN_HOST_CSV,
    N_EPOCHS_1, N_EPOCHS_2_1, N_EPOCHS_2_2, N_EPOCHS_3,
    MICRO_BATCH_SIZE, GRADIENT_ACCUMULATION_STEPS,
    LR_1, LR_2_1, LR_2_2, LR_3,
    MAX_CONTENT_LEN, MAX_SEQ_LEN, MIN_LESS_PORTION, DEVICE, seed,
)

HOST_EXCLUIDO = "WINDOWS10EVAL.stefania.local"

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
TEST_SPLIT = PROJECT_ROOT / "app" / "windows_dataset" / "test_lmd_split.csv"
SLUG = HOST_EXCLUIDO.split(".")[0]
OUT_MODEL = PROJECT_ROOT / "app" / "windows_dataset" / f"resultados_lmd_loo_{SLUG}"
TEST_LOO_CSV = PROJECT_ROOT / "app" / "windows_dataset" / f"test_loo_{SLUG}.csv"


def treinar(dataset_path, output_path):
    output_path.mkdir(parents=True, exist_ok=True)
    dataset = CustomDataset(str(dataset_path), drop_duplicates=False)
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, device=DEVICE,
                   max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN,
                              max_content_len=MAX_CONTENT_LEN)

    dl1 = DataLoader(dataset, batch_size=MICRO_BATCH_SIZE, num_workers=4,
                     sampler=BalancedSampler(dataset, target_ratio=MIN_LESS_PORTION, max_samples=1000),
                     collate_fn=collator, drop_last=True)
    print("\n" + "*" * 10 + " Fase 1: Llama (LoRA) " + "*" * 10)
    model.set_train_only_Llama()
    trainModel(model, dl1, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_1, LR_1)
    del dl1

    _labels = dataset.get_label()
    _n0, _n1 = int((_labels == 0).sum()), int((_labels == 1).sum())
    _maj = max(_n0, _n1)
    _total = _maj + max(int(MIN_LESS_PORTION * _maj / (1 - MIN_LESS_PORTION)), min(_n0, _n1))
    limite = min(_total - 1, 24000)
    print(f"[*] Sampler: {_n0} normais + {_n1} ataque → a usar {limite} amostras/época")

    dl = DataLoader(dataset, batch_size=MICRO_BATCH_SIZE, num_workers=4,
                    sampler=BalancedSampler(dataset, target_ratio=MIN_LESS_PORTION, max_samples=limite),
                    collate_fn=collator, drop_last=True)
    print("\n" + "*" * 10 + " Fase 2: projector " + "*" * 10)
    model.set_train_only_projector()
    trainModel(model, dl, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_2_1, LR_2_1)
    print("\n" + "*" * 10 + " Fase 3: projector + Bert " + "*" * 10)
    model.set_train_projectorAndBert()
    trainModel(model, dl, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_2_2, LR_2_2)
    print("\n" + "*" * 10 + " Fase 4: modelo inteiro " + "*" * 10)
    model.set_finetuning_all()
    trainModel(model, dl, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_3, LR_3)

    print(f"[*] A salvar em {output_path}")
    model.save_ft_model(str(output_path))
    del model, dataset, dl
    torch.cuda.empty_cache()
    gc.collect()


def avaliar(ft_path, test_csv):
    """Mesmo caminho generativo do eval.py (uma decisão por janela)."""
    dataset = CustomDataset(str(test_csv), drop_duplicates=False)
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, ft_path=str(ft_path), device=DEVICE,
                   max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    model.eval()
    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN,
                              max_content_len=MAX_CONTENT_LEN)
    dl = DataLoader(dataset, batch_size=8, num_workers=4, collate_fn=collator, drop_last=False)

    preds, labels, fora = [], [], 0
    with torch.no_grad():
        for batch in dl:
            out = model(batch['inputs'].to(DEVICE), batch['seq_positions'])
            textos = model.Llama_tokenizer.batch_decode(out, skip_special_tokens=True)
            for texto, l in zip(textos, batch['labels']):
                if isinstance(l, str):
                    t = 1 if 'anomalous' in l.lower() else 0
                else:
                    t = 1 if int(l) >= 1 else 0
                m = re.search(r'normal|anomalous', texto, re.IGNORECASE)
                if not m:
                    fora += 1
                    labels.append(t)
                    preds.append(1 - t)
                    continue
                labels.append(t)
                preds.append(1 if m.group().lower() == 'anomalous' else 0)

    print("\n" + "=" * 60)
    print(f" RESULTADO LOO LogLLM — host excluído: {HOST_EXCLUIDO}")
    print("=" * 60)
    if fora:
        print(f"[AVISO] {fora} janela(s) fora do padrão (contadas como erro).")
    m = confusion_matrix(labels, preds, labels=[0, 1])
    print(f"VN={m[0][0]}  FP={m[0][1]}  FN={m[1][0]}  VP={m[1][1]}")
    print(classification_report(labels, preds, labels=[0, 1], digits=4,
                                target_names=["Normal (0)", "Anomalia (1)"]))


if __name__ == "__main__":
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

    df_train = pd.read_csv(DATA_TRAIN_HOST_CSV)
    df_train['Label'] = pd.to_numeric(df_train['Label'], errors='coerce').fillna(0).astype(int)
    df_train.loc[df_train['Label'] >= 1, 'Label'] = 1
    n_antes = len(df_train)
    df_train = df_train[df_train['Computer'] != HOST_EXCLUIDO].reset_index(drop=True)
    print(f"[*] LOO: removidas {n_antes - len(df_train)} janelas de treino do host {HOST_EXCLUIDO} "
          f"({len(df_train)} restantes)")
    df_train = simular_ambiente_real_soc(df_train)

    df_test = pd.read_csv(TEST_SPLIT)
    df_test['Label'] = pd.to_numeric(df_test['Label'], errors='coerce').fillna(0).astype(int)
    df_test = df_test[df_test['Computer'] == HOST_EXCLUIDO].reset_index(drop=True)
    df_test.to_csv(TEST_LOO_CSV, index=False)
    print(f"[*] Teste LOO: {len(df_test)} janelas do host "
          f"({(df_test['Label'] == 0).sum()} normais / {(df_test['Label'] >= 1).sum()} ataque) "
          f"→ {TEST_LOO_CSV.name}")

    with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w', encoding='utf-8') as f:
        df_train.to_csv(f.name, index=False)
        tmp = f.name
    try:
        treinar(Path(tmp), OUT_MODEL)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

    avaliar(OUT_MODEL, TEST_LOO_CSV)
    print("\n[PIPELINE LOO CONCLUÍDO]")
