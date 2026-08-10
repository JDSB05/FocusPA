"""
auc_loo.py — o detetor LOO ordena, ou colapsou mesmo?
=====================================================

PORQUE ESTE SCRIPT EXISTE
-------------------------
A experiencia leave-one-host-out mediu, no anfitriao nao visto, especificidade 0%
e sensibilidade 100%: o modelo respondeu 'anomalous' as 165 janelas. Esse resultado
foi lido como colapso da representacao, mas o caminho generativo faz `argmax` sobre
os logits (model.py:363) e DEITA FORA a pontuacao. "Disse anomalous a tudo" pode
significar duas coisas muito diferentes:

  (a) COLAPSO REAL     — as pontuacoes nao separam nada (AUC ~ 0,5);
  (b) LIMIAR DESLOCADO — as pontuacoes continuam a ordenar ataques acima de
                         benignos (AUC >> 0,5), mas todas cairam do mesmo lado
                         do ponto de corte implicito do argmax.

No caso (b) a correcao e trivial e NAO exige retreinar: basta calibrar um limiar,
e esse limiar pode ser fixado apenas com telemetria BENIGNA do anfitriao novo,
que e exatamente o que a recolha passiva fornece.

Este script nao altera nenhum ficheiro do pipeline. Reconstroi o mesmo prompt que
LogLLM.forward() constroi, corre UMA passagem, e le os logits da primeira posicao
gerada em vez de lhes aplicar argmax.

Uso:
    python scripts/experiencias/auc_loo.py
    python scripts/experiencias/auc_loo.py --modelo resultados_lmd_final   # controlo: host visto
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch.utils.data import DataLoader
from tqdm import tqdm

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "app" / "LogLLM"))
sys.path.insert(0, str(Path(__file__).resolve().parent))  # irmãos desta pasta

from customDataset import CustomDataset, CustomCollator  # noqa: E402
from model import LogLLM, stack_and_pad_left  # noqa: E402

BERT_PATH = str(PROJECT_ROOT / "bert-base-uncased")
LLAMA_BASE_PATH = str(PROJECT_ROOT / "Meta-Llama-3-8B")
DATASET_DIR = PROJECT_ROOT / "app" / "windows_dataset"
TEST_CSV = DATASET_DIR / "test_lmd_split.csv"

BATCH_SIZE = 8
MAX_CONTENT_LEN = 100
MAX_SEQ_LEN = 128
DEVICE = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")

# O anfitriao retido no treino LOO. As janelas deste anfitriao no test split sao
# as unicas verdadeiramente "nao vistas" para o modelo LOO.
HOST_LOO = "WINDOWS10EVAL.stefania.local"


def ids_dos_veredictos(model):
    """Token IDs que decidem o veredicto na 1.a posicao gerada.

    O prompt termina em 'The sequence is' e o alvo de treino e
    'The sequence is normal.' / 'The sequence is anomalous.'. E, portanto, o
    PRIMEIRO token apos o prefixo que carrega a decisao.
    """
    tok = model.Llama_tokenizer
    ids = {}
    for palavra in ("normal", "anomalous"):
        # sem token de inicio; com espaco a frente, como aparece na sequencia real
        seq = tok(f" {palavra}", add_special_tokens=False)["input_ids"]
        ids[palavra] = seq[0]
    if ids["normal"] == ids["anomalous"]:
        raise RuntimeError("Os dois veredictos partilham o primeiro token — "
                           "este metodo de pontuacao nao se aplica.")
    return ids["normal"], ids["anomalous"]


@torch.no_grad()
def pontuar(model, inputs, seq_positions, id_normal, id_anomalous):
    """Margem logit(anomalous) - logit(normal) na 1.a posicao gerada.

    Replica a construcao de prompt de LogLLM.forward() sem lhe tocar; a unica
    diferenca e nao aplicar argmax.
    """
    outputs = model.Bert_model(**inputs).pooler_output
    outputs = model.projector(outputs.float()).half()
    seq_embeddings = torch.tensor_split(outputs, seq_positions)

    prefixo = "The sequence is"
    ids_prefixo = model.Llama_tokenizer(prefixo, padding=True, return_tensors="pt")["input_ids"][0, 1:].to(DEVICE)

    dtype = model._get_llama_embed_dtype()
    emb = (model.Llama_model.model.model.embed_tokens
           if hasattr(model.Llama_model, "model") and hasattr(model.Llama_model.model, "model")
           else model.Llama_model.model.embed_tokens)
    instruc = emb(model.instruc_tokens["input_ids"])
    emb_prefixo = emb(ids_prefixo)

    ins1 = instruc[0][model.instruc_tokens["attention_mask"][0].bool()].to(dtype=dtype)
    ins2 = instruc[1][model.instruc_tokens["attention_mask"][1].bool()][1:].to(dtype=dtype)

    prompts = [torch.cat([ins1, s.to(dtype=dtype), ins2, emb_prefixo.to(dtype=dtype)])
               for s in seq_embeddings]
    inputs_embeds, attention_mask = stack_and_pad_left(prompts)

    logits = model.Llama_model(inputs_embeds=inputs_embeds.to(dtype=dtype),
                               attention_mask=attention_mask).logits[:, -1, :].float()
    return (logits[:, id_anomalous] - logits[:, id_normal]).cpu().numpy()


def metricas(y, s):
    """AUC por contagem de pares concordantes (equivale a Mann-Whitney U).

    Implementada aqui para o script nao depender de sklearn nesta parte e para
    que o valor seja auditavel linha a linha.
    """
    pos, neg = s[y == 1], s[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    ordem = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), float)
    ranks[ordem] = np.arange(1, len(s) + 1)
    # media dos ranks em empates
    vals, inv, cont = np.unique(s, return_inverse=True, return_counts=True)
    soma = np.zeros(len(vals))
    np.add.at(soma, inv, ranks)
    ranks = (soma / cont)[inv]
    return (ranks[y == 1].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modelo", default="resultados_lmd_loo_WINDOWS10EVAL",
                    help="pasta do checkpoint em app/windows_dataset/")
    ap.add_argument("--host", default=HOST_LOO)
    ap.add_argument("--normalizar", action="store_true",
                    help="aplica a mesma normalizacao de vocabulario usada no treino "
                         "(obrigatorio para checkpoints *vocabnorm*, senao o modelo "
                         "avalia texto num formato que nunca viu)")
    args = ap.parse_args()

    if "vocabnorm" in args.modelo and not args.normalizar:
        print("[AVISO] checkpoint treinado com vocabulario normalizado mas --normalizar "
              "nao foi passado: a avaliacao seria invalida. A ativar automaticamente.")
        args.normalizar = True

    caminho = DATASET_DIR / args.modelo
    if not caminho.exists():
        raise FileNotFoundError(f"checkpoint nao encontrado: {caminho}")

    # --- so as janelas do anfitriao retido ---
    df = pd.read_csv(TEST_CSV)
    col = "Computer" if "Computer" in df.columns else None
    if col is None:
        raise RuntimeError("test_lmd_split.csv sem coluna 'Computer' — nao da para isolar o host.")
    df_host = df[df[col] == args.host].reset_index(drop=True)
    print(f"[*] {args.host}: {len(df_host)} janelas "
          f"({(df_host['Label'] == 0).sum()} normais / {(df_host['Label'] == 1).sum()} ataque)")
    if df_host.empty:
        raise RuntimeError("nenhuma janela para este host")

    if args.normalizar:
        from train_loo_vocabnorm import normalizar
        df_host["Content"] = df_host["Content"].astype(str).map(normalizar)
        print("[*] vocabulario normalizado (mesmas regras do treino)")

    tmp = DATASET_DIR / "_auc_loo_tmp.csv"
    df_host.to_csv(tmp, index=False)
    try:
        dataset = CustomDataset(str(tmp), drop_duplicates=False)
        print(f"[*] a carregar {args.modelo}...")
        model = LogLLM(BERT_PATH, LLAMA_BASE_PATH, ft_path=str(caminho), device=DEVICE,
                       is_train_mode=False, max_content_len=MAX_CONTENT_LEN, max_seq_len=MAX_SEQ_LEN)
        model.eval()

        id_n, id_a = ids_dos_veredictos(model)
        print(f"[*] token 'normal'={id_n} | 'anomalous'={id_a}")

        collator = CustomCollator(model.Bert_tokenizer, max_seq_len=MAX_SEQ_LEN,
                                  max_content_len=MAX_CONTENT_LEN)
        dl = DataLoader(dataset, batch_size=BATCH_SIZE, collate_fn=collator, drop_last=False)

        scores, labels = [], []
        for lote in tqdm(dl, desc="pontuar"):
            inputs = {k: v.to(DEVICE) for k, v in lote["inputs"].items()}
            seq_positions = lote["seq_positions"]  # tensor_split exige indices em CPU
            scores.append(pontuar(model, inputs, seq_positions, id_n, id_a))
            labels.append(np.array([1 if str(v).lower().startswith("anomal") else 0
                                    for v in np.atleast_1d(lote["labels"])]))
    finally:
        tmp.unlink(missing_ok=True)

    s = np.concatenate(scores)
    y = np.concatenate(labels)[:len(s)]
    auc = metricas(y, s)

    print("\n" + "=" * 72)
    print(f" MARGEM logit(anomalous) - logit(normal) — {args.modelo}")
    print("=" * 72)
    print(f"   janelas: {len(s)}  ({(y==0).sum()} normais / {(y==1).sum()} ataque)")
    print(f"   margem em NORMAIS : mediana {np.median(s[y==0]):+8.3f}  "
          f"[{s[y==0].min():+.2f}, {s[y==0].max():+.2f}]")
    print(f"   margem em ATAQUES : mediana {np.median(s[y==1]):+8.3f}  "
          f"[{s[y==1].min():+.2f}, {s[y==1].max():+.2f}]")
    print(f"   margens > 0 (=> argmax diria 'anomalous'): {(s>0).sum()}/{len(s)}")
    print()
    print(f"   AUC = {auc:.4f}")
    print()
    if auc >= 0.75:
        print("   >> O modelo ORDENA bem. O colapso do LOO e de LIMIAR, nao de")
        print("      representacao: um corte calibrado recupera deteccao utilizavel,")
        print("      e pode ser fixado so com telemetria benigna do anfitriao novo.")
    elif auc >= 0.6:
        print("   >> Ordenacao parcial. Ha sinal, mas fraco; calibrar ajuda pouco")
        print("      sem tambem corrigir os rotulos de treino.")
    else:
        print("   >> Sem ordenacao util (AUC ~ 0,5): o colapso e de representacao.")
        print("      Calibrar o limiar nao resolve; a via e corrigir os rotulos de")
        print("      treino (hosts attackrange 100% Label 1) ou treino adversarial.")

    # --- que limiar seria preciso, e o que se ganharia ---
    if auc and auc > 0.5:
        print("\n   Calibracao possivel (limiar = percentil das margens dos NORMAIS):")
        print(f"   {'percentil':>10} {'limiar':>10} {'especif.':>9} {'sensib.':>9}")
        for p in (80, 90, 95, 99):
            lim = np.percentile(s[y == 0], p)
            esp = (s[y == 0] <= lim).mean() * 100
            sen = (s[y == 1] > lim).mean() * 100
            print(f"   {p:>9}% {lim:>10.3f} {esp:>8.1f}% {sen:>8.1f}%")
        print("\n   (o limiar sai SO dos normais — nao precisa de rotulos de ataque)")
    print("=" * 72)


if __name__ == "__main__":
    main()
