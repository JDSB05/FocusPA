import os
import gc
import tempfile
from pathlib import Path
import numpy as np
import pandas as pd
import torch
from tqdm import tqdm
from torch import nn
from model import LogLLM
from torch.utils.data import DataLoader
from customDataset import CustomDataset, CustomCollator, BalancedSampler
from torch import optim
import random

# =========================================================================
# CONFIGURAÇÃO DINÂMICA DE CAMINHOS BASE
# =========================================================================
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

BERT_PATH = str(PROJECT_ROOT / "bert-base-uncased")
LLAMA_BASE_PATH = str(PROJECT_ROOT / "Meta-Llama-3-8B")

DATA_LMD_CSV = r"C:\Users\jesus\Documents\Focuspa\LMD\LMD_PROPRIO_LOGLLM_FINAL.csv"

# Janelas por-host com split temporal e sem fuga de dados, geradas por
# app/windows_dataset/gerar_janelas_lmd.py. Se existirem, têm PRIORIDADE
# sobre o pipeline legado (DATA_LMD_CSV + split aleatório).
DATA_TRAIN_HOST_CSV = PROJECT_ROOT / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
DATA_TEST_HOST_CSV = PROJECT_ROOT / "LMD" / "LMD_JANELAS_HOST_TEST.csv"

OUT_MODEL_FINAL = str(PROJECT_ROOT / "app" / "windows_dataset" / "resultados_lmd_final")
TEST_SPLIT_PATH = str(PROJECT_ROOT / "app" / "windows_dataset" / "test_lmd_split.csv")

# =========================================================================
# REPRODUTIBILIDADE CIENTÍFICA
# =========================================================================
seed = 42
random.seed(seed)
np.random.seed(seed)
torch.manual_seed(seed)
if torch.cuda.is_available():
    torch.cuda.manual_seed_all(seed)

# =========================================================================
# HIPERPARÂMETROS OTIMIZADOS
# =========================================================================
N_EPOCHS_1 = 1
N_EPOCHS_2_1 = 1
N_EPOCHS_2_2 = 1
N_EPOCHS_3 = 1  

BATCH_SIZE = 16
MICRO_BATCH_SIZE = 8  
GRADIENT_ACCUMULATION_STEPS = BATCH_SIZE // MICRO_BATCH_SIZE

LR_1 = 5e-4
LR_2_1 = 5e-4
LR_2_2 = 5e-5
LR_3 = 5e-5
MAX_CONTENT_LEN = 100
MAX_SEQ_LEN = 128
# Rácio-alvo da classe minoritária no sampler. 0.3 é o valor do paper LogLLM:
# treinar a 50/50 ensina um prior irrealista (produção é maioritariamente
# benigna) e empurra o modelo para sobre-prever 'anomalous' — foi um dos
# fatores da especificidade baixa observada no daemon. 0.3 mantém o reforço
# da minoria sem destruir a calibração do prior.
MIN_LESS_PORTION = 0.3

DEVICE = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")

# =========================================================================
# SIMULAÇÃO DE AMBIENTE SOC REAL
# =========================================================================
def simular_ambiente_real_soc(df, drop_prob=0.15, swap_prob=0.15, delimiter=";-;"):
    print(f"[*] 📡 A simular ruído de rede SOC: {drop_prob*100}% Perda, {swap_prob*100}% Latência Assíncrona...")
    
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

def print_number_of_trainable_model_parameters(model):
    params = set()
    trainable_model_params = 0
    all_model_params = 0
    for _, param in model.named_parameters():
        all_model_params += param.numel()
        if param.requires_grad:
            params.add(param)
            trainable_model_params += param.numel()
    print(f"all params num: {all_model_params}, trainable param num: {trainable_model_params}")
    return params

def trainModel(model, dataloader, gradient_accumulation_steps, n_epochs, lr):
    criterion = nn.CrossEntropyLoss(reduction='mean')
    trainable_model_params = print_number_of_trainable_model_parameters(model)
    optimizer = torch.optim.AdamW(trainable_model_params, lr=lr)
    scheduler = optim.lr_scheduler.ExponentialLR(optimizer, gamma=0.7)

    normal_tokens = model.Llama_tokenizer('The sequence is normal.')['input_ids']
    anomalous_tokens = model.Llama_tokenizer('The sequence is anomalous.')['input_ids']
    special_normal_tokens = set(normal_tokens) - set(anomalous_tokens)
    special_anomalous_tokens = set(anomalous_tokens) - set(normal_tokens)

    total_steps = n_epochs * len(dataloader)
    scheduler_step = max(int(total_steps / 10), 1)

    steps = 0
    for epoch in range(int(n_epochs)):
        total_acc, total_acc_count, total_count, train_loss = 0, 0, 0, 0
        pbar = tqdm(dataloader, desc='Epoch {}/{}'.format(epoch, n_epochs))
        for i_th, bathc_i in enumerate(pbar):
            steps += 1
            inputs = bathc_i['inputs'].to(DEVICE)
            seq_positions = bathc_i['seq_positions']
            labels = bathc_i['labels']

            outputs, targets = model.train_helper(inputs, seq_positions, labels)
            loss = criterion(outputs, targets) / gradient_accumulation_steps
            loss.backward()

            if ((i_th + 1) % gradient_accumulation_steps == 0) or ((i_th + 1) == len(dataloader)):
                optimizer.step()
                optimizer.zero_grad()

            acc_mask = torch.zeros_like(targets, device=DEVICE).bool()
            for token in special_normal_tokens.union(special_anomalous_tokens):
                acc_mask[targets == token] = True

            if acc_mask.sum() > 0:
                total_acc += (outputs.argmax(1)[acc_mask] == targets[acc_mask]).sum().item()
                total_acc_count += acc_mask.sum()

            train_loss += loss.item() * gradient_accumulation_steps * targets.size(0)
            total_count += targets.size(0)

            if steps % scheduler_step == 0:
                scheduler.step()
            pbar.set_postfix(lr=scheduler.get_last_lr()[0], loss=loss.item() * gradient_accumulation_steps)

        if total_count > 0:
            train_loss_epoch = train_loss / total_count
            train_acc_epoch = total_acc / total_acc_count if total_acc_count > 0 else 0
            print(f"[Epoch {epoch + 1}] [loss: {train_loss_epoch:3f}] [acc: {train_acc_epoch:3f}]")

def executar_treino(dataset_path, output_path):
    print(f"\n\n" + "="*60)
    print(f" INICIANDO TREINO LOGLLM (LMD DATASET)")
    print(f" Dataset de Treino: {dataset_path}")
    print(f" Guardar Resultados em: {output_path}")
    print("="*60 + "\n")

    Path(output_path).mkdir(parents=True, exist_ok=True)
    dataset = CustomDataset(dataset_path, drop_duplicates=False)
    
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, device=DEVICE, max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN, max_content_len=MAX_CONTENT_LEN)

    dataloader_max_samples = DataLoader(
        dataset, batch_size=MICRO_BATCH_SIZE, num_workers=4,
        sampler=BalancedSampler(dataset, target_ratio=MIN_LESS_PORTION, max_samples=1000),
        collate_fn=collator, drop_last=True
    )
    print("\n" + "*" * 10 + " Start training Llama (LoRA) " + "*" * 10)
    model.set_train_only_Llama()
    trainModel(model, dataloader_max_samples, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_1, LR_1)
    del dataloader_max_samples

    # Usar (quase) todo o dataset balanceado nas fases 2-4 em vez de 8000
    # amostras fixas: com ~21k janelas por-host, limitar a 8000 desperdiça a
    # diversidade das janelas normais (a classe onde o modelo mais errava).
    # O teto do BalancedSampler é majoritária + minoritária oversampled;
    # max_samples tem de ficar ABAIXO desse total (senão ValueError).
    _labels = dataset.get_label()
    _n0, _n1 = int((_labels == 0).sum()), int((_labels == 1).sum())
    _maj, _min = max(_n0, _n1), min(_n0, _n1)
    _total_balanceado = _maj + max(int(MIN_LESS_PORTION * _maj / (1 - MIN_LESS_PORTION)), _min)
    limite_amostras = min(_total_balanceado - 1, 24000, )
    print(f"[*] Sampler: {_n0} normais + {_n1} ataque → teto balanceado {_total_balanceado} | a usar {limite_amostras} amostras/época")

    dataloader = DataLoader(
        dataset, batch_size=MICRO_BATCH_SIZE, num_workers=4,
        sampler=BalancedSampler(dataset, target_ratio=MIN_LESS_PORTION, max_samples=limite_amostras),
        collate_fn=collator, drop_last=True
    )
    
    print("\n" + "*" * 10 + " Start training projector " + "*" * 10)
    model.set_train_only_projector()
    trainModel(model, dataloader, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_2_1, LR_2_1)
    
    print("\n" + "*" * 10 + " Start training projector and Bert " + "*" * 10)
    model.set_train_projectorAndBert()
    trainModel(model, dataloader, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_2_2, LR_2_2)
    
    print("\n" + "*" * 10 + " Start training entire model " + "*" * 10)
    model.set_finetuning_all()
    trainModel(model, dataloader, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_3, LR_3)

    print(f"\n[*] A salvar modelo final em: {output_path}")
    model.save_ft_model(output_path)
    print(f"[✓] Treino Concluído com Sucesso!")

    del model
    del dataset
    del dataloader
    torch.cuda.empty_cache()
    gc.collect()

if __name__ == '__main__':
    print("\n[*] 🛠️ A inicializar pipeline LMD Unificado...")

    if DATA_TRAIN_HOST_CSV.exists() and DATA_TEST_HOST_CSV.exists():
        # =====================================================================
        # PIPELINE NOVO — janelas por-host, split temporal, sem fuga de dados.
        # O split JÁ FOI FEITO pelo gerador (fronteira temporal por máquina +
        # dedup + anti-leak). Voltar a baralhar e re-dividir aqui reintroduziria
        # a fuga que se eliminou.
        # =====================================================================
        print(f"[*] Modo POR-HOST: {DATA_TRAIN_HOST_CSV.name} / {DATA_TEST_HOST_CSV.name}")
        df_train = pd.read_csv(DATA_TRAIN_HOST_CSV)
        df_test = pd.read_csv(DATA_TEST_HOST_CSV)

        for df in (df_train, df_test):
            # Defesa em profundidade: LMD-2023 tem classes 1 (EoRS) e 2 (EoHT),
            # ambas ataques. O gerador novo já emite binário; se vier um CSV
            # antigo com 2s, colapsa para 1 em vez de os deixar cair no sampler.
            df['Label'] = pd.to_numeric(df['Label'], errors='coerce').fillna(0).astype(int)
            df.loc[df['Label'] >= 1, 'Label'] = 1

        # Ruído SOC (drop/swap intra-janela) APENAS no treino: simula perda e
        # latência do collector DENTRO de um host. O teste fica intacto para
        # medir o desempenho na distribuição real.
        df_train = simular_ambiente_real_soc(df_train)

    else:
        # =====================================================================
        # PIPELINE LEGADO (compatibilidade) — corre gerar_janelas_lmd.py para
        # ativar o modo por-host.
        # =====================================================================
        print("[AVISO] CSVs por-host não encontrados. A usar pipeline legado "
              "(split aleatório — sujeito a fuga de dados com janelas sobrepostas).")
        df_lmd = pd.read_csv(DATA_LMD_CSV)

        df_lmd['Label'] = pd.to_numeric(df_lmd['Label'], errors='coerce').fillna(0).astype(int)
        # LMD-2023: classe 2 (EoHT) também é ataque — nunca descartar.
        df_lmd.loc[df_lmd['Label'] >= 1, 'Label'] = 1

        # Baralhamento Macro
        df_lmd = df_lmd.sample(frac=1, random_state=seed).reset_index(drop=True)

        # Split 80/20 Estrito (ANTES do ruído, para não contaminar o teste)
        split_idx = int(len(df_lmd) * 0.8)
        df_train = df_lmd.iloc[:split_idx].copy()
        df_test = df_lmd.iloc[split_idx:].copy()

        # Injetar Ruído Temporal SOC apenas no treino
        df_train = simular_ambiente_real_soc(df_train)

    print("\n" + "="*50)
    print(" 📊 DISTRIBUIÇÃO (TREINO / TESTE):")
    print(f"   -> Treino: Normais (0): {(df_train['Label'] == 0).sum()} | Ataque (1): {(df_train['Label'] == 1).sum()}")
    print(f"   -> Teste:  Normais (0): {(df_test['Label'] == 0).sum()} | Ataque (1): {(df_test['Label'] == 1).sum()}")
    print("="*50 + "\n")

    df_test.to_csv(TEST_SPLIT_PATH, index=False)
    print(f"[✓] Split de teste salvo em: {TEST_SPLIT_PATH} ({len(df_test)} amostras)")
    
    with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w', encoding='utf-8') as temp_train:
        df_train.to_csv(temp_train.name, index=False)
        temp_train_path = temp_train.name

    try:
        executar_treino(temp_train_path, OUT_MODEL_FINAL)
    finally:
        if os.path.exists(temp_train_path):
            os.remove(temp_train_path)
            print("[*] Ficheiro temporário de treino limpo da memória.")
            
    print("\n\n" + "="*60)
    print(" [PIPELINE DE TREINO COMPLETO CONCLUÍDO] ")
    print("====================================================")