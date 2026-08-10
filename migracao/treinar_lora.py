"""
treinar_lora.py — FASE 7: treinar o LogLLM com os rótulos do RCA
================================================================

O QUE FAZ
---------
Chama o `executar_treino` de `app/LogLLM/train.py` — o mesmo código, os mesmos
hiperparâmetros, as mesmas 4 fases — apontado ao corpus da empresa em vez do LMD.

PORQUE NÃO SE ESCREVEU UM TREINO NOVO
--------------------------------------
Porque a comparação com os resultados do LMD só é válida se o procedimento for o mesmo,
e porque as 4 fases têm nomes que já rebentaram um treino uma vez: são
`set_train_only_Llama` → `set_train_only_projector` → `set_train_projectorAndBert` →
`set_finetuning_all`. Reutilizar em vez de reescrever elimina essa classe de erro.

A ÚNICA ADAPTAÇÃO (e porquê)
-----------------------------
O `train.py` fixa `max_samples=1000` na 1.ª fase, um valor pensado para as 21 mil
janelas do LMD. Um corpus de empresa recém-migrada tem centenas, e o `BalancedSampler`
rebenta com `ValueError` se lhe pedirem mais amostras do que o total balanceado. Em vez
de alterar o `train.py` (código partilhado com a tese), embrulha-se aqui o sampler para
limitar o pedido ao que existe. O comportamento com datasets grandes fica idêntico.

DUAS VARIANTES, ESCOLHIDAS POR MEDIÇÃO E NÃO POR PRINCÍPIO
-----------------------------------------------------------
  --base lmd    parte dos adaptadores treinados no LMD (transferência)
  --base zero   parte do modelo base (só dados da empresa)
Não há resposta teórica para qual é melhor: o LMD pode dar representação útil ou pode
trazer o atalho de ambiente da outra organização. Corre-se as duas e mede-se.

⚠️ GPU EXCLUSIVA: recusa arrancar com o daemon ligado.
"""

import argparse
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import RAIZ, barra, consola_utf8, MICRO_LOTE_MIGRACAO  # noqa: E402

DESTINO_BASE = RAIZ / "app" / "windows_dataset"
ADAPTADORES_LMD = DESTINO_BASE / "resultados_lmd_final"


def verificar_gpu_livre():
    import psutil
    for p in psutil.process_iter():
        try:
            if "anomaly_service" in " ".join(p.cmdline() or []):
                sys.exit(f"[erro] daemon a correr (PID {p.pid}) — parar antes de treinar.")
        except Exception:
            continue


def main():
    consola_utf8()
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True, help="CSV de treino (fase 6)")
    ap.add_argument("--saida", required=True, help="pasta do checkpoint a criar")
    ap.add_argument("--base", choices=["lmd", "zero"], default="lmd",
                    help="lmd = continuar dos adaptadores do LMD; zero = do modelo base")
    ap.add_argument("--forcar-gpu", action="store_true", dest="forcar")
    ap.add_argument("--seed", type=int, default=None,
                    help="semente opcional; sem ela mantém-se o 42 do train.py "
                         "(comportamento original). Só para varrer variância entre corridas.")
    args = ap.parse_args()

    if not args.forcar:
        verificar_gpu_livre()

    saida = Path(args.saida)
    if saida.exists():
        shutil.rmtree(saida)
    saida.mkdir(parents=True, exist_ok=True)

    # Continuar do LMD = arrancar com os adaptadores lá dentro; o train.py carrega o
    # que existir na pasta de saída antes de treinar.
    if args.base == "lmd":
        if not ADAPTADORES_LMD.exists():
            sys.exit(f"[erro] não existe {ADAPTADORES_LMD}")
        for f in ADAPTADORES_LMD.iterdir():
            if f.is_file():
                shutil.copy2(f, saida / f.name)
            else:
                shutil.copytree(f, saida / f.name, dirs_exist_ok=True)
        print(f"   ponto de partida: adaptadores do LMD copiados para {saida}")
    else:
        print("   ponto de partida: modelo base (sem transferência do LMD)")

    sys.path.insert(0, str(RAIZ / "app" / "LogLLM"))
    import importlib.util
    spec = importlib.util.spec_from_file_location("_train", RAIZ / "app" / "LogLLM" / "train.py")
    treino = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(treino)

    # --- micro-lote da migração ----------------------------------------------
    # Ler a janela inteira multiplica por ~128 as sequências que o BERT processa
    # por passo. A micro-lote 8 (o valor do train.py) a memória gráfica esgota-se
    # e o Windows derrama para RAM partilhada, degradando 200x SEM erro nenhum.
    # O lote efetivo mantém-se via acumulação, logo a otimização não muda.
    treino.MICRO_BATCH_SIZE = MICRO_LOTE_MIGRACAO
    treino.GRADIENT_ACCUMULATION_STEPS = max(
        treino.BATCH_SIZE // max(MICRO_LOTE_MIGRACAO, 1), 1)
    print(f"   micro-lote {treino.MICRO_BATCH_SIZE}, acumulação "
          f"{treino.GRADIENT_ACCUMULATION_STEPS} (lote efetivo {treino.BATCH_SIZE})")

    # --- semente opcional -----------------------------------------------------
    # O train.py fixa seed=42 no import (acima). Re-semear AQUI, depois do import e
    # antes do executar_treino, é a única forma de variar a semente sem editar o
    # train.py (código partilhado com a tese). Sem --seed nada muda.
    if args.seed is not None:
        import random as _random
        import numpy as _np
        import torch as _torch
        _random.seed(args.seed); _np.random.seed(args.seed); _torch.manual_seed(args.seed)
        if _torch.cuda.is_available():
            _torch.cuda.manual_seed_all(args.seed)
        treino.seed = args.seed
        print(f"   semente: {args.seed}")

    # --- continuar dos adaptadores do LMD ---
    # O `executar_treino` constrói o LogLLM sem `ft_path`, ou seja, sempre de raiz.
    # Para partir dos pesos do LMD sem alterar o train.py, injeta-se o `ft_path` na
    # construção do modelo. (Copiar os ficheiros para a pasta de saída, como se fazia
    # antes, não tinha efeito nenhum — o treino nunca os lia.)
    if args.base == "lmd":
        _LogLLM = treino.LogLLM

        def com_adaptadores(*a, **kw):
            kw.setdefault("ft_path", str(saida))
            return _LogLLM(*a, **kw)

        treino.LogLLM = com_adaptadores

    # --- adaptação do sampler a corpus pequeno (ver docstring) ---
    import pandas as pd
    df = pd.read_csv(args.corpus)
    n0, n1 = int((df["Label"] == 0).sum()), int((df["Label"] == 1).sum())
    maj, mino = max(n0, n1), min(n0, n1)
    total_balanceado = maj + max(int(treino.MIN_LESS_PORTION * maj /
                                     (1 - treino.MIN_LESS_PORTION)), mino)
    limite = max(16, min(1000, total_balanceado - 1))
    original = treino.BalancedSampler

    def sampler_limitado(dataset, target_ratio, max_samples=None, **kw):
        pedido = min(max_samples or limite, total_balanceado - 1)
        return original(dataset, target_ratio=target_ratio, max_samples=pedido, **kw)

    treino.BalancedSampler = sampler_limitado

    barra("FASE 7 — TREINO DO LORA COM RÓTULOS DO RCA")
    print(f"   corpus : {args.corpus}")
    print(f"   janelas: {len(df)} ({n0} normais / {n1} ataque) | "
          f"teto balanceado {total_balanceado}")
    print(f"   base   : {args.base}")
    print(f"   saída  : {saida}\n", flush=True)

    t0 = time.time()
    treino.executar_treino(args.corpus, str(saida))
    print(f"\n   treino concluído em {(time.time()-t0)/60:.1f} min -> {saida}")


if __name__ == "__main__":
    main()
