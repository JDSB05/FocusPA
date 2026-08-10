"""
retreinar_logllm_verificacao.py — re-treino do LogLLM para verificação, sem destruir nada
==========================================================================================

PORQUE ESTE SCRIPT EXISTE
-------------------------
Correr `python app/LogLLM/train.py` reescreve DOIS artefactos dos quais dependem todos os
números da dissertação:

  1. `app/windows_dataset/resultados_lmd_final/` — os adaptadores LoRA de produção, que
     sustentam o eval estático (F1 96,33 %), as sessões do daemon e as experiências LOO;
  2. `app/windows_dataset/test_lmd_split.csv` — a partição de teste sobre a qual TODAS
     essas medições foram feitas.

Reproduzir o treino é legítimo e desejável; apagar a base de comparação enquanto se faz
isso não é. Este script replica exatamente o pré-processamento do `train.py` (importado,
não copiado), escreve o modelo numa pasta nova e **não toca na partição de teste**. No
fim, o `eval.py` pode ser corrido contra os dois pontos de controlo e comparados.

O QUE É REPLICADO, E PORQUÊ CADA PASSO
--------------------------------------
- Colapso das classes 1 (EoRS) e 2 (EoHT) para 1: ambas são ataque; deixar 2s no CSV
  fá-los cair silenciosamente no `BalancedSampler`.
- Ruído SOC (`simular_ambiente_real_soc`) só no treino: simula perda e latência do
  coletor dentro de um anfitrião. Aplicá-lo ao teste falsearia a medição.
- Nada é baralhado nem re-dividido: o split temporal por anfitrião já foi feito pelo
  gerador, e voltar a dividir aqui reintroduziria a fuga de dados que ele eliminou.

⚠️ GPU exclusiva. Recusa arrancar com o daemon ligado.

Uso:
    python scripts/modelo/retreinar_logllm_verificacao.py --saida resultados_lmd_verificacao
"""

import argparse
import importlib.util
import os
import sys
import tempfile
import time
from pathlib import Path

import pandas as pd

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent


def carregar_train():
    """Importa o train.py sem executar o bloco __main__ (que reescreveria tudo)."""
    sys.path.insert(0, str(RAIZ / "app" / "LogLLM"))
    spec = importlib.util.spec_from_file_location("_train_logllm",
                                                  RAIZ / "app" / "LogLLM" / "train.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def verificar_gpu_livre():
    import psutil
    for p in psutil.process_iter():
        try:
            if "anomaly_service" in " ".join(p.cmdline() or []):
                sys.exit(f"[erro] daemon a correr (PID {p.pid}) — parar antes de treinar.")
        except Exception:
            continue


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--saida", default="resultados_lmd_verificacao",
                    help="nome da pasta em app/windows_dataset/ (NUNCA resultados_lmd_final)")
    ap.add_argument("--forcar-gpu", action="store_true", dest="forcar")
    args = ap.parse_args()

    if args.saida.strip() == "resultados_lmd_final":
        sys.exit("[erro] recusado: essa pasta é a de produção e sustenta os números da tese.")
    if not args.forcar:
        verificar_gpu_livre()

    treino = carregar_train()
    destino = RAIZ / "app" / "windows_dataset" / args.saida

    df_train = pd.read_csv(treino.DATA_TRAIN_HOST_CSV)
    df_train["Label"] = pd.to_numeric(df_train["Label"], errors="coerce").fillna(0).astype(int)
    df_train.loc[df_train["Label"] >= 1, "Label"] = 1
    n0, n1 = int((df_train["Label"] == 0).sum()), int((df_train["Label"] == 1).sum())
    df_train = treino.simular_ambiente_real_soc(df_train)

    print("=" * 70)
    print(" RE-TREINO DO LOGLLM PARA VERIFICAÇÃO")
    print("=" * 70)
    print(f"   treino  : {treino.DATA_TRAIN_HOST_CSV.name} — {len(df_train)} janelas "
          f"({n0} normais / {n1} ataque)")
    print(f"   saída   : {destino}")
    print(f"   partição de teste: INTACTA ({Path(treino.TEST_SPLIT_PATH).name} não é reescrito)")
    print("=" * 70, flush=True)

    with tempfile.NamedTemporaryFile(delete=False, suffix=".csv", mode="w",
                                     encoding="utf-8") as tmp:
        df_train.to_csv(tmp.name, index=False)
        caminho_tmp = tmp.name

    t0 = time.time()
    try:
        treino.executar_treino(caminho_tmp, str(destino))
    finally:
        if os.path.exists(caminho_tmp):
            os.remove(caminho_tmp)

    print(f"\n[OK] treino concluído em {(time.time()-t0)/60:.1f} min -> {destino}")
    print("     avaliar com:  python scripts/modelo/avaliar_checkpoint.py --modelo "
          f"{args.saida}")


if __name__ == "__main__":
    main()
