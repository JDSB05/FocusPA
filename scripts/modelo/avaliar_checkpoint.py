"""
avaliar_checkpoint.py — corre o eval.py contra QUALQUER ponto de controlo
==========================================================================

O `eval.py` tem o caminho do modelo fixo em `resultados_lmd_final`, o que impede
comparar dois pontos de controlo sem editar o ficheiro. Este script importa-o e
redireciona apenas essa constante, mantendo o resto do procedimento — a mesma partição
de teste, o mesmo caminho generativo, a mesma contabilização — para que os valores
sejam comparáveis com os já reportados.

Nada é reescrito: nem o modelo, nem a partição de teste.

Uso:
    python scripts/modelo/avaliar_checkpoint.py --modelo resultados_lmd_verificacao
"""

import argparse
import importlib.util
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RAIZ = Path(__file__).resolve().parent.parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modelo", required=True,
                    help="pasta do ponto de controlo em app/windows_dataset/")
    args = ap.parse_args()

    caminho = RAIZ / "app" / "windows_dataset" / args.modelo
    if not caminho.exists():
        sys.exit(f"[erro] não existe: {caminho}")

    sys.path.insert(0, str(RAIZ / "app" / "LogLLM"))
    spec = importlib.util.spec_from_file_location("_eval_logllm",
                                                  RAIZ / "app" / "LogLLM" / "eval.py")
    aval = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aval)          # o eval.py só corre no bloco __main__
    aval.MODEL_PATH = str(caminho)

    print(f"[*] ponto de controlo: {caminho}")
    print(f"[*] partição de teste : {aval.TEST_DATA_PATH}\n", flush=True)
    aval.evaluate_model()


if __name__ == "__main__":
    main()
