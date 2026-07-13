import os
import re
from pathlib import Path
import torch
import numpy as np
import pandas as pd
from tqdm import tqdm
from sklearn.metrics import classification_report, confusion_matrix
from torch.utils.data import DataLoader

from model import LogLLM
from customDataset import CustomDataset, CustomCollator

# =========================================================================
# CONFIGURAÇÃO DE CAMINHOS
# =========================================================================
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

BERT_PATH = str(PROJECT_ROOT / "bert-base-uncased")
LLAMA_BASE_PATH = str(PROJECT_ROOT / "Meta-Llama-3-8B")

MODEL_PATH = str(PROJECT_ROOT / "app" / "windows_dataset" / "resultados_lmd_final")
TEST_DATA_PATH = str(PROJECT_ROOT / "app" / "windows_dataset" / "test_lmd_split.csv")

# =========================================================================
# PARÂMETROS ESTRUTURAIS
# =========================================================================
BATCH_SIZE = 8
MAX_CONTENT_LEN = 100
MAX_SEQ_LEN = 128
DEVICE = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")

def evaluate_model():
    print("="*60)
    print(" INICIANDO AVALIAÇÃO DO MODELO LOGLLM")
    print(f" Dataset de Teste (Inédito): {TEST_DATA_PATH}")
    print(f" Modelo Fine-Tuned: {MODEL_PATH}")
    print("="*60 + "\n")

    if not os.path.exists(TEST_DATA_PATH):
        raise FileNotFoundError(f"[ERRO] Ficheiro de teste não encontrado: {TEST_DATA_PATH}.")
    
    # --- AUDITORIA DE CLASSES NO TESTE ---
    df_test = pd.read_csv(TEST_DATA_PATH)
    num_normais = len(df_test[df_test['Label'] == 0])
    num_anomalias = len(df_test[df_test['Label'] == 1])
    print("\n📊 DISTRIBUIÇÃO NO SPLIT DE TESTE:")
    print(f"   -> Janelas Normais (0): {num_normais}")
    print(f"   -> Janelas de Ataque (1): {num_anomalias}")
    print("-" * 60 + "\n")

    print("[*] A carregar amostras de teste...")
    dataset = CustomDataset(TEST_DATA_PATH, drop_duplicates=False)
    
    print("[*] A montar a arquitetura LLaMA + BERT e a carregar pesos (LoRA)...")
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, ft_path=MODEL_PATH, device=DEVICE, 
                   max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    model.eval()

    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN, max_content_len=MAX_CONTENT_LEN)
    dataloader = DataLoader(dataset, batch_size=BATCH_SIZE, num_workers=4, collate_fn=collator, drop_last=False)

    # =====================================================================
    # AVALIAÇÃO POR JANELA via caminho GENERATIVO — o mesmo da produção
    # (anomaly_service.inferir_anomalias): model(inputs, seq_positions) →
    # decode → regex 'normal|anomalous'. Uma decisão por janela.
    #
    # NOTA METODOLÓGICA: a versão anterior contava por TOKEN do alvo
    # (train_helper + argmax). Como 'anomalous' contém 2 tokens exclusivos
    # e 'normal' apenas 1, cada janela de ataque votava 2× (support 2138
    # para 1069 janelas), inflacionando a precisão da classe anomalia.
    # =====================================================================
    all_preds = []
    all_labels = []
    fora_do_padrao = 0

    print("\n[*] A iniciar motor de inferência (generativo, por janela)...")
    with torch.no_grad():
        for batch in tqdm(dataloader, desc="Progresso da Inferência"):
            inputs = batch['inputs'].to(DEVICE)
            seq_positions = batch['seq_positions']
            raw_labels = batch['labels']

            outputs_ids = model(inputs, seq_positions)
            textos = model.Llama_tokenizer.batch_decode(outputs_ids, skip_special_tokens=True)

            for texto, l in zip(textos, raw_labels):
                if isinstance(l, str):
                    true_class = 1 if 'anomalous' in l.lower() else 0
                else:
                    true_class = 1 if int(l) >= 1 else 0

                m = re.search(r'normal|anomalous', texto, re.IGNORECASE)
                if not m:
                    # Output fora do padrão: contabilizado à parte e tratado
                    # como a decisão MAIS DESFAVORÁVEL ao modelo (erro).
                    fora_do_padrao += 1
                    all_labels.append(true_class)
                    all_preds.append(1 - true_class)
                    continue

                pred_class = 1 if m.group().lower() == 'anomalous' else 0
                all_labels.append(true_class)
                all_preds.append(pred_class)

    if fora_do_padrao:
        print(f"[AVISO] {fora_do_padrao} janela(s) com output fora do padrão "
              f"('normal'/'anomalous' ausente) — contadas como erro do modelo.")

    print("\n" + "="*60)
    print(" RESULTADOS FINAIS DA INFERÊNCIA")
    print("="*60)
    
    if len(all_labels) == 0:
        print("[ERRO FATAL] O modelo não gerou tokens compatíveis com o espaço de classificação.")
        return

    print("\n[ MATRIZ DE CONFUSÃO ]")
    print("                Predito Normal | Predito Anomalia")
    matriz = confusion_matrix(all_labels, all_preds)
    print(f"Verdadeiro Normal   | {matriz[0][0]:<14} | {matriz[0][1]}")
    if len(matriz) > 1:
        print(f"Verdadeiro Anomalia | {matriz[1][0]:<14} | {matriz[1][1]}")
    
    print("\n[ MÉTRICAS ESTATÍSTICAS ]")
    print(classification_report(all_labels, all_preds, digits=4, target_names=["Normal (0)", "Anomalia (1)"]))

if __name__ == '__main__':
    evaluate_model()