# -*- coding: utf-8 -*-
"""
Comparação justa: Random Forest + TF-IDF avaliada no MESMO split de teste do LogLLM
(test_lmd_split.csv, 5160 janelas, split por host sem fuga), com o mesmo ruído SOC
aplicado ao treino que o train.py do LogLLM usa.

Variante A: 'eval copy.py' original (80/20 aleatório do CSV de treino) — para referência.
Variante B: treino = LMD_JANELAS_HOST_TRAIN.csv (com ruído), teste = test_lmd_split.csv (limpo)
            — protocolo idêntico ao eval.py do LogLLM.
"""
import sys
sys.stdout.reconfigure(encoding="utf-8")

import random
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

TRAIN_CSV = r"C:\Users\jesus\Documents\Focuspa\LMD\LMD_JANELAS_HOST_TRAIN.csv"
TEST_CSV = r"C:\Users\jesus\Documents\Focuspa\app\windows_dataset\test_lmd_split.csv"

seed = 42
random.seed(seed)
np.random.seed(seed)


def simular_ambiente_real_soc(df, drop_prob=0.15, swap_prob=0.15, delimiter=";-;"):
    def perturbar_sequencia(conteudo):
        if not isinstance(conteudo, str):
            return conteudo
        logs = conteudo.split(delimiter)
        if len(logs) <= 2:
            return conteudo
        logs_perturbados = []
        for log in logs:
            if random.random() > drop_prob:
                logs_perturbados.append(log)
        if len(logs_perturbados) < max(2, len(logs) // 3):
            logs_perturbados = logs.copy()
        i = 0
        while i < len(logs_perturbados) - 1:
            if random.random() < swap_prob:
                logs_perturbados[i], logs_perturbados[i + 1] = logs_perturbados[i + 1], logs_perturbados[i]
                i += 2
            else:
                i += 1
        return delimiter.join(logs_perturbados)

    df = df.copy()
    df["Content"] = df["Content"].astype(str).apply(perturbar_sequencia)
    return df


def relatorio(nome, y_true, y_pred):
    print("\n" + "=" * 70)
    print(f" {nome}")
    print("=" * 70)
    m = confusion_matrix(y_true, y_pred, labels=[0, 1])
    vn, fp, fn, vp = m[0][0], m[0][1], m[1][0], m[1][1]
    print(f"VN={vn}  FP={fp}  FN={fn}  VP={vp}")
    print(classification_report(y_true, y_pred, labels=[0, 1], digits=4,
                                target_names=["Normal (0)", "Anomalia (1)"]))
    esp = vn / (vn + fp) if (vn + fp) else float("nan")
    print(f"Especificidade (classe normal): {esp:.4f}")


df_train_raw = pd.read_csv(TRAIN_CSV)
df_train_raw["Label"] = pd.to_numeric(df_train_raw["Label"], errors="coerce").fillna(0).astype(int)
df_test = pd.read_csv(TEST_CSV)
df_test["Label"] = pd.to_numeric(df_test["Label"], errors="coerce").fillna(0).astype(int)

hosts_train = set(df_train_raw["Computer"].unique())
hosts_test = set(df_test["Computer"].unique())
print(f"Hosts no treino: {len(hosts_train)} | Hosts no teste: {len(hosts_test)} "
      f"| Hosts em comum: {len(hosts_train & hosts_test)}")

# ---------------------------------------------------------------- Variante A
print("\n[Variante A] Protocolo do 'eval copy.py' (80/20 aleatório do CSV de treino)...")
df_a = df_train_raw.sample(frac=1, random_state=seed).reset_index(drop=True)
df_a = simular_ambiente_real_soc(df_a)
split_idx = int(len(df_a) * 0.8)
tr, te = df_a.iloc[:split_idx], df_a.iloc[split_idx:]
vec_a = TfidfVectorizer(max_features=5000)
Xtr = vec_a.fit_transform(tr["Content"].values)
Xte = vec_a.transform(te["Content"].values)
rf_a = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)
rf_a.fit(Xtr, tr["Label"].values)
relatorio("VARIANTE A — RF, 80/20 aleatório do treino (protocolo do eval copy.py)",
          te["Label"].values, rf_a.predict(Xte))

# ---------------------------------------------------------------- Variante B
print("\n[Variante B] Protocolo do eval.py: treino completo (ruidoso) → test_lmd_split.csv...")
random.seed(seed)
np.random.seed(seed)
df_b = simular_ambiente_real_soc(df_train_raw)
vec_b = TfidfVectorizer(max_features=5000)
Xtr_b = vec_b.fit_transform(df_b["Content"].values)
Xte_b = vec_b.transform(df_test["Content"].astype(str).values)
rf_b = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)
rf_b.fit(Xtr_b, df_b["Label"].values)
y_pred_b = rf_b.predict(Xte_b)
relatorio("VARIANTE B — RF, mesmo split de teste do LogLLM (test_lmd_split.csv)",
          df_test["Label"].values, y_pred_b)

# Estratificação por host no teste (variante B)
print("\n[Variante B] Erros por host no teste:")
df_res = df_test.copy()
df_res["pred"] = y_pred_b
for host, g in df_res.groupby("Computer"):
    m = confusion_matrix(g["Label"], g["pred"], labels=[0, 1])
    vn, fp, fn, vp = m[0][0], m[0][1], m[1][0], m[1][1]
    print(f"  {host:45s} n={len(g):5d}  VN={vn:5d} FP={fp:4d} FN={fn:4d} VP={vp:5d}")