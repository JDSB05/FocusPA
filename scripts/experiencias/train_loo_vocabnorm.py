"""
train_loo_vocabnorm.py — normalizar o vocabulário resolve o colapso em anfitrião novo?
======================================================================================

EXPERIÊNCIA
-----------
O diagnóstico de 2026-07-27 (scripts/experiencias/diagnostico_atalho.py) mediu que **92,2 % do
vocabulário do anfitrião retido nunca aparece no treino**. Os exemplos mostram porquê:
GUIDs de registo, identificadores de objeto e valores hexadecimais que são únicos por
máquina e por execução. Não têm significado transferível — são ruído que ocupa
vocabulário e ajuda a identificar a máquina.

Hipótese: substituindo esses tokens por marcadores genéricos, o vocabulário partilhado
entre anfitriões aumenta e o modelo é forçado a apoiar-se na estrutura do evento
(processo, ação, alvo) em vez de em identificadores irrepetíveis.

CONTROLO — porque o treino NÃO é encolhido
------------------------------------------
Compara-se com a corrida `resultados_loo_semruido_WINDOWS10EVAL` (AUC 0,6617), que usou
exatamente os mesmos dados e a mesma configuração de treino. Reduzir o número de passos
tornaria ambíguo qualquer resultado: uma AUC diferente poderia vir da normalização OU de
menos treino. Mantém-se tudo igual e muda-se UMA variável — o texto.

Uso:
    python scripts/experiencias/train_loo_vocabnorm.py
    python scripts/experiencias/auc_loo.py --modelo resultados_loo_vocabnorm_WINDOWS10EVAL --normalizar
"""

import re
import sys
import tempfile
from pathlib import Path

import pandas as pd

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "app" / "LogLLM"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts" / "experiencias"))

from train import (  # noqa: E402
    simular_ambiente_real_soc, DATA_TRAIN_HOST_CSV,
)
from train_loo_semruido import treinar  # reutiliza o protocolo de 4 fases  # noqa: E402

HOST_LOO = "WINDOWS10EVAL.stefania.local"
PADRAO_RUIDO = "attackrange"
SLUG = HOST_LOO.split(".")[0]
OUT_MODEL = PROJECT_ROOT / "app" / "windows_dataset" / f"resultados_loo_vocabnorm_{SLUG}"

# Regras de normalização, da mais específica para a mais geral. A ordem importa:
# o GUID tem de ser apanhado antes da regra genérica de hexadecimais, senão esta
# parte-o aos pedaços.
REGRAS = [
    # GUID/UUID completo, com ou sem chavetas: {ddc2ac6d-721d-98e0-dd32-f4fb28834614}
    (re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I), "<GUID>"),
    # Endereços/handles longos: 000001adeee48950, 0x7ffd2c1e0000
    (re.compile(r"\b(?:0x)?[0-9a-f]{8,}\b", re.I), "<HEX>"),
    # Chaves de inventário e sequências numéricas longas (>=6 dígitos): 00000a, 115921505
    (re.compile(r"\b\d{6,}\b"), "<NUM>"),
]


def normalizar(texto: str) -> str:
    """Substitui identificadores voláteis por marcadores genéricos.

    NÃO toca em nomes de processos, caminhos de programas nem EventIDs: é
    exatamente essa a informação comportamental que se quer preservar.
    """
    t = str(texto)
    for rx, marca in REGRAS:
        t = rx.sub(marca, t)
    return t


def main():
    df = pd.read_csv(DATA_TRAIN_HOST_CSV)
    n0 = len(df)
    df = df[df["Computer"] != HOST_LOO]
    df = df[~df["Computer"].str.contains(PADRAO_RUIDO, na=False)].reset_index(drop=True)

    antes = df["Content"].astype(str)
    df["Content"] = antes.map(normalizar)

    # quanto se reduziu de facto
    vocab = lambda s: set(w for t in s for w in re.findall(r"[A-Za-z0-9_<>]+", t.lower()))
    v_antes, v_depois = vocab(antes.head(2000)), vocab(df["Content"].head(2000))

    print("=" * 74)
    print(" TREINO LOO COM VOCABULÁRIO NORMALIZADO")
    print("=" * 74)
    print(f"   janelas: {n0} -> {len(df)} (sem {HOST_LOO}, sem *{PADRAO_RUIDO}*)")
    print(f"   fração anómala: {df['Label'].mean():.3f}")
    print(f"   vocabulário (amostra de 2000 janelas): {len(v_antes)} -> {len(v_depois)} "
          f"({(1-len(v_depois)/max(1,len(v_antes)))*100:.1f}% menos)")
    ex = antes.iloc[0]
    i = ex.find("REGISTRY")
    if i > 0:
        print(f"\n   exemplo ANTES : ...{ex[i:i+90]}")
        print(f"   exemplo DEPOIS: ...{normalizar(ex)[i:i+90]}")
    print("=" * 74, flush=True)

    df = simular_ambiente_real_soc(df)
    tmp = tempfile.NamedTemporaryFile(suffix=".csv", delete=False)
    tmp.close()
    try:
        df.to_csv(tmp.name, index=False)
        treinar(Path(tmp.name), OUT_MODEL)
    finally:
        Path(tmp.name).unlink(missing_ok=True)

    print("\nProximo passo (a avaliação TEM de normalizar também):")
    print(f"   python scripts/experiencias/auc_loo.py --modelo {OUT_MODEL.name} --normalizar")
    print("   comparar com: LOO 0,4984 | sem ruído 0,6617 | produção 0,7779")


if __name__ == "__main__":
    main()
