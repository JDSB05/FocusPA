import pandas as pd
import numpy as np
import random
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

# =========================================================================
# CONFIGURAÇÃO DE CAMINHOS (IGUAL AO LOGLLM)
# =========================================================================
# Ajusta se a pasta principal for diferente
DATA_LMD_CSV = r"C:\Users\jesus\Documents\Focuspa\LMD\LMD_PROPRIO_LOGLLM_FINAL.csv"

# =========================================================================
# REPRODUTIBILIDADE ESTRITA
# =========================================================================
seed = 42
random.seed(seed)
np.random.seed(seed)

# =========================================================================
# SIMULAÇÃO DE RUÍDO (Cópia exata do train.py para manter coerência)
# =========================================================================
def simular_ambiente_real_soc(df, drop_prob=0.15, swap_prob=0.15, delimiter=";-;"):
    def perturbar_sequencia(conteudo):
        if not isinstance(conteudo, str): return conteudo
        logs = conteudo.split(delimiter)
        if len(logs) <= 2: return conteudo
            
        logs_perturbados = []
        for log in logs:
            if random.random() > drop_prob:
                logs_perturbados.append(log)
                
        if len(logs_perturbados) < max(2, len(logs) // 3):
            logs_perturbados = logs.copy()

        i = 0
        while i < len(logs_perturbados) - 1:
            if random.random() < swap_prob:
                logs_perturbados[i], logs_perturbados[i+1] = logs_perturbados[i+1], logs_perturbados[i]
                i += 2 
            else:
                i += 1
        return delimiter.join(logs_perturbados)

    df['Content'] = df['Content'].astype(str).apply(perturbar_sequencia)
    return df

def executar_baseline():
    print("="*60)
    print(" INICIANDO AVALIAÇÃO BASELINE (RANDOM FOREST + TF-IDF)")
    print("="*60 + "\n")

    print("[*] 1. A carregar o dataset unificado...")
    df_lmd = pd.read_csv(DATA_LMD_CSV)
    df_lmd['Label'] = pd.to_numeric(df_lmd['Label'], errors='coerce').fillna(0).astype(int)

    print(f"[*] 2. A baralhar e aplicar ruído SOC (seed={seed})...")
    df_lmd = df_lmd.sample(frac=1, random_state=seed).reset_index(drop=True)
    df_lmd = simular_ambiente_real_soc(df_lmd)

    print("[*] 3. A executar o split 80/20 idêntico ao do LogLLM...")
    split_idx = int(len(df_lmd) * 0.8)
    df_train = df_lmd.iloc[:split_idx]
    df_test = df_lmd.iloc[split_idx:]

    X_train_text = df_train['Content'].values
    y_train = df_train['Label'].values
    X_test_text = df_test['Content'].values
    y_test = df_test['Label'].values

    print("[*] 4. A extrair features (TF-IDF Vectorization)...")
    # O TF-IDF conta a frequência das palavras, não percebe contexto bidirecional
    vectorizer = TfidfVectorizer(max_features=5000)
    X_train = vectorizer.fit_transform(X_train_text)
    X_test = vectorizer.transform(X_test_text)

    print("[*] 5. A treinar o Random Forest...")
    rf_clf = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)
    rf_clf.fit(X_train, y_train)

    print("[*] 6. A prever resultados no split de Teste...")
    y_pred = rf_clf.predict(X_test)

    print("\n" + "="*60)
    print(" RESULTADOS FINAIS DA BASELINE (RANDOM FOREST)")
    print("="*60)

    print("\n[ MATRIZ DE CONFUSÃO ]")
    print("                Predito Normal | Predito Anomalia")
    matriz = confusion_matrix(y_test, y_pred)
    print(f"Verdadeiro Normal   | {matriz[0][0]:<14} | {matriz[0][1]}")
    if len(matriz) > 1:
        print(f"Verdadeiro Anomalia | {matriz[1][0]:<14} | {matriz[1][1]}")
    
    print("\n[ MÉTRICAS ESTATÍSTICAS ]")
    print(classification_report(y_test, y_pred, labels=[0, 1], digits=4, target_names=["Normal (0)", "Anomalia (1)"]))

if __name__ == "__main__":
    executar_baseline()

