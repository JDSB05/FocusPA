"""
avaliar.py — FASE 8: o modelo treinado com rótulos automáticos presta?
=======================================================================

O QUE MEDE, E CONTRA O QUÊ
---------------------------
Nas MESMAS janelas de teste (período operacional recente, nunca vistas no treino):

  1. LogLLM treinado com os rótulos do RCA — AUC pela margem
     `logit(anomalous) − logit(normal)` e ponto de operação pelo sinal dessa margem.
     O método de pontuação é o do `scripts/experiencias/auc_loo.py`, importado.
  2. Detetor de uma classe da fase 2 — o que já havia sem rótulo nenhum.
  3. Razão de compressão gzip — o piso trivial, sem treino nenhum.

E contra DUAS verdades diferentes:
  - `Label` (o rótulo automático que o RCA produziu) — mede se o aluno aprendeu o professor;
  - `Label_verdade` (o rótulo real do dataset) — mede se o professor tinha razão.
    Numa empresa real esta segunda coluna não existiria; existe aqui porque o ensaio é
    feito sobre dados rotulados, e é o que permite dizer se o ciclo funciona.

CRITÉRIO DE ADOÇÃO (definido antes de correr)
----------------------------------------------
O modelo só substitui o detetor de uma classe se bater **o piso trivial** e **o detetor
de uma classe** na AUC contra `Label_verdade`. Não basta ganhar ao acaso: um modelo que
não bate uma linha de gzip não está a contribuir nada.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch.utils.data import DataLoader

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import (RAIZ, auc, barra, consola_utf8, escrever_json,  # noqa: E402
                   indices_emparelhados, matriz_estatisticas, piso_trivial)

sys.path.insert(0, str(RAIZ / "app" / "LogLLM"))
sys.path.insert(0, str(RAIZ / "scripts" / "experiencias"))

BATCH = 8
DEVICE = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")


def pontuar_logllm(caminho_modelo, csv_teste):
    """Margem logit(anomalous) − logit(normal) por janela (método do auc_loo.py)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("_auc_loo", RAIZ / "scripts" / "experiencias" / "auc_loo.py")
    aucmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aucmod)

    from customDataset import CustomDataset, CustomCollator
    from model import LogLLM

    modelo = LogLLM(aucmod.BERT_PATH, aucmod.LLAMA_BASE_PATH, ft_path=str(caminho_modelo),
                    is_train_mode=False, device=DEVICE,
                    max_content_len=aucmod.MAX_CONTENT_LEN, max_seq_len=aucmod.MAX_SEQ_LEN)
    modelo.eval()
    dataset = CustomDataset(str(csv_teste), drop_duplicates=False)
    collator = CustomCollator(modelo.Bert_tokenizer, max_seq_len=aucmod.MAX_SEQ_LEN,
                              max_content_len=aucmod.MAX_CONTENT_LEN)
    carregador = DataLoader(dataset, batch_size=BATCH, shuffle=False, collate_fn=collator)
    id_normal, id_anomalo = aucmod.ids_dos_veredictos(modelo)

    margens, rotulos = [], []
    with torch.no_grad():
        for lote in carregador:
            inputs = {k: v.to(DEVICE) for k, v in lote["inputs"].items()}
            margens.append(aucmod.pontuar(modelo, inputs, lote["seq_positions"],
                                          id_normal, id_anomalo))
            rotulos.append(np.array([1 if str(v).lower().startswith("anomal") else 0
                                     for v in np.atleast_1d(lote["labels"])]))
    del modelo
    torch.cuda.empty_cache()
    return np.concatenate(margens), np.concatenate(rotulos)


def metricas_binarias(y, previsto):
    vp = int(((previsto == 1) & (y == 1)).sum())
    fp = int(((previsto == 1) & (y == 0)).sum())
    vn = int(((previsto == 0) & (y == 0)).sum())
    fn = int(((previsto == 0) & (y == 1)).sum())
    prec = vp / max(vp + fp, 1)
    rec = vp / max(vp + fn, 1)
    return {"VP": vp, "FP": fp, "VN": vn, "FN": fn,
            "precisao": prec, "recall": rec,
            "f1": 2 * prec * rec / max(prec + rec, 1e-9),
            "especificidade": vn / max(vn + fp, 1)}


def main():
    consola_utf8()
    ap = argparse.ArgumentParser()
    ap.add_argument("--saida", default="saida_migracao")
    ap.add_argument("--modelos", nargs="+", required=True,
                    help="pastas de checkpoints a avaliar (nome=caminho ou só caminho)")
    ap.add_argument("--conjunto", choices=["teste", "selecao"], default="teste",
                    help="selecao = para decidir entre configurações; teste = número "
                         "final, a tocar uma única vez")
    ap.add_argument("--avaliar-tudo", action="store_true", dest="avaliar_tudo",
                    help="avalia em TODAS as janelas operacionais fora do treino, com o "
                         "rótulo verdadeiro (só possível em dados rotulados)")
    args = ap.parse_args()

    base = Path(args.saida)
    if args.avaliar_tudo:
        # Conjunto de avaliação INDEPENDENTE dos rótulos automáticos: TODAS as janelas
        # do período operacional que não entraram no treino, com o rótulo verdadeiro.
        # É o único teste que mede o modelo sem ser através do professor — e é muito
        # maior (todas as janelas, não só as investigadas).
        janelas = pd.read_csv(base / "janelas" / "janelas_pontuadas.csv")
        treino = pd.read_csv(base / "corpus" / "treino.csv")
        usados = set(treino["Content"])
        df = janelas[(janelas["periodo"] == "operacional") &
                     (~janelas["Content"].isin(usados))].reset_index(drop=True)
        df["Label_verdade"] = df["Label"]
        csv_teste = base / "corpus" / "_avaliacao_completa.csv"
        df.to_csv(csv_teste, index=False)
        print(f"   [modo completo] {len(df)} janelas operacionais fora do treino")
    else:
        csv_teste = base / "corpus" / f"{args.conjunto}.csv"
        if not csv_teste.exists():
            sys.exit(f"[erro] não existe {csv_teste} — correr corpus.py primeiro")
        df = pd.read_csv(csv_teste)
        print(f"   partição: {args.conjunto}")
    y_auto = df["Label"].values.astype(int)
    y_real = df["Label_verdade"].values.astype(int)

    barra("FASE 8 — AVALIAÇÃO")
    print(f"   teste: {len(df)} janelas | rótulo automático: "
          f"{int((y_auto==0).sum())} normais / {int((y_auto==1).sum())} ataque")
    print(f"          rótulo verdadeiro : {int((y_real==0).sum())} normais / "
          f"{int((y_real==1).sum())} ataque")
    print(f"   concordância automático×verdade: {(y_auto==y_real).mean()*100:.1f} %")

    resultados = {}

    margens_modelo = {}   # nome -> pontuacoes por janela (avaliacao emparelhada)

    # --- piso trivial: MAXIMO sobre as estatisticas triviais ---
    # (era so o gzip; medido no OpTC, o n.o de caracteres dava 0,9893 contra 0,9069
    # do gzip, ou seja, o controlo escolhido a partida era o mais fraco)
    _M = matriz_estatisticas(df["Content"].astype(str).tolist())
    s_gzip = _M[:, 0]
    _p_real, _q_real = piso_trivial(y_real, matriz=_M)
    _p_auto, _q_auto = piso_trivial(y_auto, matriz=_M)
    resultados["piso trivial (sem treino)"] = {
        "auc_verdade": _p_real, "auc_auto": _p_auto,
        "estatistica_verdade": _q_real, "estatistica_auto": _q_auto}
    resultados["piso gzip (sem treino)"] = {
        "auc_verdade": auc(y_real, s_gzip), "auc_auto": auc(y_auto, s_gzip)}
    print(f"   piso trivial: {_p_real:.4f} (melhor estatistica: {_q_real})")

    # --- detetor de uma classe da fase 2 ---
    try:
        import joblib
        margens_uc = np.full(len(df), np.nan)
        for host, g in df.groupby("Computer"):
            pasta = base / "detetores" / host.replace(".", "_") / "detetor.joblib"
            if pasta.exists():
                det = joblib.load(pasta)
                margens_uc[g.index] = det.pontuar(g["Content"].astype(str).tolist())
        if not np.isnan(margens_uc).all():
            resultados["detetor de uma classe (fase 2)"] = {
                "auc_verdade": auc(y_real[~np.isnan(margens_uc)], margens_uc[~np.isnan(margens_uc)]),
                "auc_auto": auc(y_auto[~np.isnan(margens_uc)], margens_uc[~np.isnan(margens_uc)])}
    except Exception as e:
        print(f"   [aviso] detetor de uma classe indisponível: {e}")

    # --- modelos LogLLM ---
    for spec in args.modelos:
        nome, _, caminho = spec.partition("=")
        if not caminho:
            caminho, nome = nome, Path(nome).name
        print(f"\n   a pontuar {nome} ...", flush=True)
        margem, y_dataset = pontuar_logllm(caminho, csv_teste)
        # o dataloader não baralha e não deduplica: a ordem tem de bater certo com o
        # CSV, senão as métricas seriam calculadas contra rótulos trocados
        if len(margem) != len(y_auto) or not (y_dataset == y_auto).all():
            sys.exit(f"[erro] desalinhamento dataset ({len(margem)}) × CSV ({len(y_auto)})")
        previsto = (margem > 0).astype(int)
        margens_modelo[nome] = margem      # guardado para a avaliacao emparelhada
        resultados[nome] = {
            "auc_verdade": auc(y_real, margem), "auc_auto": auc(y_auto, margem),
            "operacao_vs_verdade": metricas_binarias(y_real, previsto),
            "operacao_vs_auto": metricas_binarias(y_auto, previsto),
            "fracao_prevista_anomala": float(previsto.mean()),
        }
        # por anfitrião: é onde se vê se generaliza ou se decorou uma máquina
        # Por anfitrião, contra AS DUAS referências. A do rótulo automático é a única
        # que existe numa organização real — é por ela que se decide entre
        # configurações. A da verdade só existe em ensaio e serve para reportar.
        por_host = {}
        for host, g in df.groupby("Computer"):
            idx = g.index.values
            reg = {"n": len(idx)}
            if len(set(y_auto[idx])) > 1:
                reg["auc_auto"] = auc(y_auto[idx], margem[idx])
                reg["minoria_auto"] = int(min((y_auto[idx] == 0).sum(),
                                              (y_auto[idx] == 1).sum()))
            if len(set(y_real[idx])) > 1:
                reg["auc_verdade"] = auc(y_real[idx], margem[idx])
            if len(reg) > 1:
                por_host[host] = reg
        resultados[nome]["por_anfitriao"] = por_host

    barra("RESULTADOS — AUC")
    print(f"   {'':<42}{'vs verdade':>14}{'vs rótulo auto':>17}")
    for nome, r in resultados.items():
        print(f"   {nome:<42}{r['auc_verdade']:>14.4f}{r['auc_auto']:>17.4f}")

    piso = resultados["piso trivial (sem treino)"]["auc_verdade"]
    uc = resultados.get("detetor de uma classe (fase 2)", {}).get("auc_verdade", 0)
    barra("PONTO DE OPERAÇÃO (sinal da margem) — contra a VERDADE")
    for nome, r in resultados.items():
        if "operacao_vs_verdade" not in r:
            continue
        m = r["operacao_vs_verdade"]
        print(f"   {nome}")
        print(f"      VP {m['VP']:>4} FP {m['FP']:>4} VN {m['VN']:>4} FN {m['FN']:>4}  |  "
              f"precisão {m['precisao']*100:5.1f} %  recall {m['recall']*100:5.1f} %  "
              f"F1 {m['f1']*100:5.1f} %  especif. {m['especificidade']*100:5.1f} %")
        if r.get("por_anfitriao"):
            for h, v in r["por_anfitriao"].items():
                mv, ma = v.get("auc_verdade"), v.get("auc_auto")
                print(f"      {h:<40} n={v['n']:<5} "
                      f"AUC verdade {f'{mv:.4f}' if mv is not None else '  -   '} | "
                      f"auto {f'{ma:.4f}' if ma is not None else '  -   '}")

    barra("VEREDICTO")
    melhor = max((n for n in resultados
                  if "gzip" not in n and "trivial" not in n and "uma classe" not in n),
                 key=lambda n: resultados[n]["auc_verdade"], default=None)
    if melhor:
        a = resultados[melhor]["auc_verdade"]
        por_host = resultados[melhor].get("por_anfitriao", {})
        print(f"   melhor modelo treinado : {melhor}")
        print(f"      AUC global          : {a:.4f}   (piso gzip {piso:.4f} | "
              f"uma classe {uc:.4f})")

        # A AUC GLOBAL NÃO DECIDE NADA quando as máquinas têm prevalências muito
        # diferentes: separar anfitriões separa as classes, e o número sai alto sem o
        # modelo perceber nada de ataques. O que decide é a AUC DENTRO de cada
        # anfitrião, que é onde o atalho de identidade não ajuda.
        if por_host:
            print("      AUC dentro de cada anfitrião (é esta que conta):")
            com_verdade, vitorias = [], 0
            for h, v in por_host.items():
                sel = (df["Computer"] == h).values
                gz_p, gz_q = piso_trivial(y_real[sel], matriz=_M[sel])
                gz = auc(y_real[sel], s_gzip[sel])
                # AUC EFETIVA do piso: max(auc, 1-auc). Uma AUC de 0,06 não é "o
                # compressor não distingue" — é distinguir ao contrário, e um
                # controlo trivial mede a informação disponível, não a convenção de
                # sinal. Medido no OpTC (2026-07-31): comparar contra o valor cru
                # dava "ADOTAR" com o piso a 0,06 quando o piso real era 0,94.
                # o piso do anfitriao e o MELHOR trivial, nao so o gzip
                gz_ef = gz_p
                mv = v.get("auc_verdade")
                if mv is None:
                    print(f"         {h:<40} n={v['n']:<5} uma só classe nesta partição")
                    continue
                com_verdade.append(mv - gz_ef)
                vitorias += mv > gz_ef
                print(f"         {h:<40} n={v['n']:<5} modelo {mv:.4f} | "
                      f"piso {gz_ef:.4f} ({gz_q}) "
                      f"{'modelo' if mv > gz_ef else 'PISO'}")
            if not com_verdade:
                print("\n   >> Nenhuma máquina com as duas classes nesta partição: o")
                print("      critério de adoção não é verificável aqui.")
                escrever_json(base / "relatorios" / "avaliacao.json", resultados)
                return
            n_host = len(com_verdade)
            print(f"\n      o modelo bate o piso efetivo em {vitorias}/{n_host} máquinas")

            # ---------------------------------------------------------------
            # Avaliacao emparelhada por comprimento (obrigatoria desde 2026-08-01)
            # ---------------------------------------------------------------
            # Sem isto nao se distingue detecao de contagem de caracteres: medido no
            # OpTC, 62 a 97 % das janelas de ataque separavam-se so pelo comprimento.
            print("\n      Emparelhado por comprimento (o confundidor neutralizado):")
            emp_margens, emp_vit, emp_n = [], 0, 0
            for h, v in por_host.items():
                sel = (df["Computer"] == h).values
                if v.get("auc_verdade") is None:
                    continue
                idx = indices_emparelhados(y_real[sel], _M[sel][:, 2])
                if idx is None:
                    print(f"         {h:<40} pares insuficientes: a tarefa e"
                          f" trivialmente separavel por comprimento")
                    continue
                ys = y_real[sel][idx]
                ps, qs = piso_trivial(ys, matriz=_M[sel][idx])
                ms = margens_modelo.get(melhor)
                if ms is None:
                    continue
                mm = auc(ys, np.asarray(ms)[sel][idx])
                emp_margens.append(mm - ps)
                emp_vit += mm > ps
                emp_n += 1
                print(f"         {h:<40} n={len(idx):<5} modelo {mm:.4f} | "
                      f"piso {ps:.4f} ({qs}) {'modelo' if mm > ps else 'PISO'}")
            if emp_n:
                resultados["emparelhado"] = {
                    "vitorias": emp_vit, "n": emp_n,
                    "margem_media": float(np.mean(emp_margens)),
                    "margem_pior": float(np.min(emp_margens))}
                print(f"         -> {emp_vit}/{emp_n} maquinas, margem media "
                      f"{np.mean(emp_margens):+.4f}")
            margem_pior = min(com_verdade)
            if vitorias == n_host and margem_pior > 0:
                print("\n   >> ADOTAR: o modelo bate o piso efetivo em TODAS as máquinas.")
                print("      O ciclo funciona e não é um artefacto de identidade.")
            elif vitorias == 0:
                print("\n   >> NÃO ADOTAR: o piso trivial iguala ou bate o modelo em todas")
                print("      as máquinas. O modelo não acrescenta capacidade discriminante")
                print("      acima de uma linha de compressão sem treino.")
            else:
                print(f"\n   >> NÃO ADOTAR AINDA: empate técnico. O modelo ganha em "
                      f"{vitorias}/{n_host}")
                print(f"      máquinas e perde nas outras (pior margem {margem_pior:+.4f}).")
                print("      Um ganho que não é consistente entre máquinas não sustenta")
                print("      substituir o controlo trivial em produção.")
        elif a > piso and a > uc:
            print("\n   >> Bate os controlos, mas sem anfitrião com as duas classes não")
            print("      é possível excluir o atalho de identidade. Não adotar ainda.")

    escrever_json(base / "relatorios" / "avaliacao.json", resultados)
    print(f"\n   {base / 'relatorios' / 'avaliacao.json'}")


if __name__ == "__main__":
    main()
