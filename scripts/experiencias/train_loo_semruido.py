"""
train_loo_semruido.py — o colapso do LOO vem dos rotulos ruidosos?
==================================================================

EXPERIENCIA
-----------
Hipotese: o detetor treinado sem WINDOWS10EVAL colapsa nesse anfitriao (AUC 0,4984,
medido com scripts/experiencias/auc_loo.py) porque o treino contem 2932 janelas dos anfitrioes
`attackrange` rotuladas 100% como ataque cujo conteudo e telemetria de plataforma
(decisao 6 do CLAUDE.md). Removendo-as, a especificidade deveria recuperar.

RESSALVA IMPORTANTE (medida antes de correr)
--------------------------------------------
A composicao do treino e:
    LAPTOP-ROPR18AK                  16398 janelas   0,006% anomalas
    win-dc-128.attackrange            2428 janelas    100%  anomalas
    WIN-J23NIGGP1Q6.sysmon_set         944 janelas   98,9%  anomalas
    WINDOWS10EVAL (host LOO)           662 janelas   77,2%  anomalas
Ou seja, a classe anomala vem quase toda de anfitrioes que sao 100% anomalos, e a
classe benigna de um anfitriao que e ~100% benigno. Remover os `attackrange` NAO
elimina esse confundimento: passa a haver um unico anfitriao a fornecer quase toda
a classe anomala (WIN-J23NIGGP1Q6) em vez de tres. A experiencia mede, por isso,
se o ruido ESPECIFICO dos attackrange (telemetria Splunk rotulada como ataque)
contribui para o colapso — nao se o confundimento anfitriao/classe desaparece.
Um resultado nulo aqui aponta para causa estrutural do conjunto de dados e nao
para os rotulos daqueles anfitrioes em particular.

ISOLAMENTO
----------
Nada do pipeline e alterado. Reutiliza train.py por importacao (como o train_loo.py
faz) e escreve para uma pasta com nome proprio. Nao toca em `resultados_lmd_final`
nem em `resultados_lmd_loo_WINDOWS10EVAL`.

Uso:
    python scripts/experiencias/train_loo_semruido.py
    python scripts/experiencias/auc_loo.py --modelo resultados_loo_semruido_WINDOWS10EVAL
"""

import sys
import tempfile
from pathlib import Path

import pandas as pd
import torch
from torch.utils.data import DataLoader

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "app" / "LogLLM"))

from customDataset import CustomDataset, CustomCollator, BalancedSampler  # noqa: E402
from model import LogLLM  # noqa: E402
from train import (  # noqa: E402
    simular_ambiente_real_soc, trainModel,
    BERT_PATH, LLAMA_BASE_PATH, DATA_TRAIN_HOST_CSV,
    N_EPOCHS_1, N_EPOCHS_2_1, N_EPOCHS_2_2, N_EPOCHS_3,
    MICRO_BATCH_SIZE, GRADIENT_ACCUMULATION_STEPS,
    LR_1, LR_2_1, LR_2_2, LR_3,
    MAX_CONTENT_LEN, MAX_SEQ_LEN, MIN_LESS_PORTION, DEVICE,
)

HOST_LOO = "WINDOWS10EVAL.stefania.local"
PADRAO_RUIDO = "attackrange"          # anfitrioes 100% Label 1 (decisao 6)
SLUG = HOST_LOO.split(".")[0]
OUT_MODEL = PROJECT_ROOT / "app" / "windows_dataset" / f"resultados_loo_semruido_{SLUG}"


def treinar(dataset_path, output_path):
    """Mesmo protocolo de 4 fases do train_loo.py, sem alteracoes."""
    output_path.mkdir(parents=True, exist_ok=True)
    dataset = CustomDataset(str(dataset_path), drop_duplicates=False)
    model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, device=DEVICE,
                   max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
    collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN,
                              max_content_len=MAX_CONTENT_LEN)

    dl1 = DataLoader(dataset, batch_size=MICRO_BATCH_SIZE, num_workers=4,
                     sampler=BalancedSampler(dataset, target_ratio=MIN_LESS_PORTION,
                                             max_samples=1000),
                     collate_fn=collator, drop_last=True)
    print("\n" + "*" * 10 + " Fase 1: Llama (LoRA) " + "*" * 10, flush=True)
    model.set_train_only_Llama()
    trainModel(model, dl1, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_1, LR_1)
    del dl1

    dl = DataLoader(dataset, batch_size=MICRO_BATCH_SIZE, num_workers=4,
                    sampler=BalancedSampler(dataset, target_ratio=MIN_LESS_PORTION),
                    collate_fn=collator, drop_last=True)
    print("\n" + "*" * 10 + " Fase 2.1: projetor " + "*" * 10, flush=True)
    model.set_train_only_projector()
    trainModel(model, dl, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_2_1, LR_2_1)

    print("\n" + "*" * 10 + " Fase 2.2: projetor + BERT " + "*" * 10, flush=True)
    model.set_train_projectorAndBert()
    trainModel(model, dl, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_2_2, LR_2_2)

    print("\n" + "*" * 10 + " Fase 3: tudo " + "*" * 10, flush=True)
    model.set_finetuning_all()
    trainModel(model, dl, GRADIENT_ACCUMULATION_STEPS, N_EPOCHS_3, LR_3)

    model.save_ft_model(str(output_path))
    print(f"\n[OK] modelo gravado em {output_path}", flush=True)


def main():
    df = pd.read_csv(DATA_TRAIN_HOST_CSV)
    n0 = len(df)

    # 1) LOO: retirar o anfitriao de avaliacao
    df = df[df["Computer"] != HOST_LOO]
    n1 = len(df)
    # 2) remover os anfitrioes de rotulagem ruidosa
    df = df[~df["Computer"].str.contains(PADRAO_RUIDO, na=False)].reset_index(drop=True)
    n2 = len(df)

    print("=" * 72)
    print(" TREINO LOO SEM OS ANFITRIOES DE ROTULAGEM RUIDOSA")
    print("=" * 72)
    print(f"   treino original            : {n0}")
    print(f"   apos remover {HOST_LOO:<28}: {n1}  (-{n0-n1})")
    print(f"   apos remover *{PADRAO_RUIDO}*{'':<19}: {n2}  (-{n1-n2})")
    print(f"   fracao anomala final       : {df['Label'].mean():.3f}")
    print("   composicao por anfitriao   :")
    for h, g in df.groupby("Computer"):
        print(f"      {h:<36} {len(g):>6} janelas, {g['Label'].mean():.3f} anomalas")
    print("=" * 72, flush=True)

    df = simular_ambiente_real_soc(df)

    tmp = tempfile.NamedTemporaryFile(suffix=".csv", delete=False)
    tmp.close()
    try:
        df.to_csv(tmp.name, index=False)
        treinar(Path(tmp.name), OUT_MODEL)
    finally:
        Path(tmp.name).unlink(missing_ok=True)

    print("\nProximo passo:")
    print(f"   python scripts/experiencias/auc_loo.py --modelo {OUT_MODEL.name}")
    print("   comparar com: LOO original AUC 0,4984 | producao AUC 0,7779")


if __name__ == "__main__":
    main()
