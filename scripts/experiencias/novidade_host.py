# -*- coding: utf-8 -*-
"""
novidade_host.py — recuperar o recall que o LogLLM perde, SEM GPU e SEM retreino
================================================================================

O QUE ISTO DESCOBRE (medido 2026-08-02)
----------------------------------------
O detetor LogLLM afinado no OpTC tem recall 52 % no ponto de operação: perde ~metade
dos ataques. Medimos porquê — os ataques perdidos parecem-se com benignos em nchar/gz,
e nem o base do LMD (AUC 0,58, acaso) nem o gzip os separam. MAS o texto das janelas
perdidas CONTÉM o IoC (ex.: `EventID 1 | powershell.exe` num host que nunca corre
PowerShell; `netstat | findstr <IP>`), só que está AFOGADO em 1-2 eventos entre 128, e o
pooling da janela lava o sinal.

Este script calcula, sem modelo, um score de NOVIDADE por janela: o evento mais raro da
janela face à linha de base BENIGNA do próprio host. É deteção por novidade relativa ao
host — mais geral que uma assinatura fixa, porque aprende do comportamento normal da
máquina em vez de uma lista de IoC.

RESULTADO E RESSALVAS (ler antes de reportar — não sobrevender)
---------------------------------------------------------------
  + Emparelhado por comprimento (o padrão-ouro do projeto) bate o piso nchar em TODOS os
    hosts (0,76-1,00 vs ~0,50). O sinal NÃO é comprimento.
  + Combinado com o modelo ("modelo dispara OU novidade acima do limiar da baseline"),
    recupera ~40 % dos ataques que o modelo perde a custo de especificidade ~0 →
    recall 52 %→72 %, especificidade mantida em 99,9 %. Calibrável SEM rótulos de ataque
    (percentil alto de um período benigno reservado).
  - A maior parte da força vem da novidade do `powershell.exe` (Empire) — específico
    deste tooling. Sem powershell, o sinal cai para AUC ~0,62 (fraco). Um atacante
    living-off-the-land com binários que o host já usa NÃO é apanhado por novidade.
  - Como detetor SOZINHO a recall alto inunda FP (recall 90 % → precisão 14 % a 4,4 %
    de prevalência): serve de COMPLEMENTO ao modelo, não de substituto.
  - ⚠️ A amostra de avaliação (avaliacao_cap150) tem os ataques ESCOLHIDOS pela triagem
    por assinatura — os fáceis. O número honesto exige correr no universo operacional
    (34 093 janelas) com uma baseline benigna RESERVADA (não a do próprio conjunto).
    Passar --baseline <csv_limpo> para isso.

USO
---
    # reproduz a medição no conjunto de avaliação
    python scripts/experiencias/novidade_host.py \\
        --janelas analises/migracao_optc_20260731/avaliacao_cap150.csv

    # honesto: baseline benigna reservada + universo operacional
    python scripts/experiencias/novidade_host.py --janelas <operacional.csv> \\
        --baseline <periodo_limpo.csv> --saida analises/rehearsal/novidade_operacional.csv

    # testar generalização para além do powershell
    python scripts/experiencias/novidade_host.py --janelas <...> --excluir powershell.exe
"""

import argparse
import math
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def eventos(txt):
    return [e.strip() for e in txt.split(";-;") if e.strip()] if isinstance(txt, str) else []


def chave(ev):
    """Tipo canónico do evento: EventID + basename(Image) + basename(File).
    Sem verbos de comando — para o score ser NOVIDADE de tipo e não assinatura."""
    eid = re.match(r"EventID\s+(\d+)", ev)
    eid = eid.group(1) if eid else "?"
    img = re.search(r"Image\s+([^\|;]+)", ev)
    img = img.group(1).strip().split("\\")[-1].lower() if img else ""
    fil = re.search(r"File\s+([^\|;]+)", ev)
    fil = fil.group(1).strip().split("\\")[-1].lower() if fil else ""
    return f"{eid}:{img}:{fil}"


def auc(y, s):
    y = np.asarray(y); s = np.asarray(s)
    pos, neg = s[y == 1], s[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    o = np.argsort(s, kind="mergesort"); r = np.empty(len(s)); r[o] = np.arange(1, len(s) + 1)
    v, inv, c = np.unique(s, return_inverse=True, return_counts=True)
    sm = np.zeros(len(v)); np.add.at(sm, inv, r); r = (sm / c)[inv]
    return (r[y == 1].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def ef(y, s):
    a = auc(y, s)
    return None if a is None else max(a, 1 - a)


def pares_por_comprimento(g, tol=0.05, seed=0):
    """Empareja cada ataque com o benigno de nchar mais próximo (em log)."""
    a = g[g.Label == 1]; b = g[g.Label == 0].reset_index()
    if len(a) == 0 or len(b) == 0:
        return []
    bl = np.log1p(b.nchar.values); pares = []
    for _, row in a.iterrows():
        d = np.abs(bl - np.log1p(row.nchar)); j = int(np.argmin(d))
        if abs(bl[j] - np.log1p(row.nchar)) <= tol:
            pares.append((row.name, int(b.loc[j, "index"])))
    return pares


def score_novidade(janelas, baseline, excluir):
    """Devolve o df de janelas com coluna 'nov' (novidade por host)."""
    excl = [e.strip().lower() for e in excluir if e.strip()]
    out = []
    for h, g in janelas.groupby("Computer"):
        base_h = baseline[baseline.Computer == h]
        ben = base_h[base_h.Label == 0] if "Label" in base_h.columns else base_h
        freq = Counter()
        for evs in ben.evs:
            for k in set(chave(x) for x in evs):
                freq[k] += 1
        n = max(len(ben), 1)

        def nov(evs):
            ks = set(chave(x) for x in evs)
            if excl:
                ks = {k for k in ks if not any(e in k for e in excl)}
            return max([-math.log((freq.get(k, 0) + 1) / (n + 1)) for k in ks] or [0.0])

        g = g.copy(); g["nov"] = g.evs.map(nov); g["_nben"] = n
        out.append(g)
    return pd.concat(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--janelas", required=True, help="CSV com Content, Label, Computer (+ margem)")
    ap.add_argument("--baseline", default=None,
                    help="CSV do período limpo reservado; default = janelas benignas do próprio conjunto (com aviso)")
    ap.add_argument("--excluir", default="", help="tokens a excluir da chave (ex.: powershell.exe)")
    ap.add_argument("--percentil", type=float, default=95.0,
                    help="percentil da baseline benigna p/ o limiar de novidade (default 95)")
    ap.add_argument("--prev", type=float, default=0.044, help="prevalência real")
    ap.add_argument("--saida", default=None, help="CSV opcional com os scores")
    args = ap.parse_args()

    jan = pd.read_csv(args.janelas)
    for c in ("Content", "Label", "Computer"):
        if c not in jan.columns:
            sys.exit(f"[erro] falta coluna {c}")
    jan["evs"] = jan.Content.map(eventos)
    if "nchar" not in jan.columns:
        jan["nchar"] = jan.Content.str.len()

    if args.baseline:
        base = pd.read_csv(args.baseline); base["evs"] = base.Content.map(eventos)
        print(f"[*] baseline reservada: {args.baseline} ({len(base)} janelas)")
    else:
        base = jan
        print("[AVISO] baseline = benignos do próprio conjunto (fuga ligeira; em produção usar --baseline)")

    R = score_novidade(jan, base, args.excluir.split(","))
    excl_txt = f" (excluído: {args.excluir})" if args.excluir else ""
    print(f"\n== NOVIDADE por host — AUC efetiva vs pisos{excl_txt} ==")
    print(f"{'host':<8}{'nben':>6}{'novid.':>9}{'nchar':>8}{'gz':>8}" + (f"{'modelo':>8}" if 'margem' in R else ""))
    for h, g in R.groupby("Computer"):
        gz = ef(g.Label, g.gz) if "gz" in g else None
        line = f"{str(h)[9:13]:<8}{int(g._nben.iloc[0]):>6}{ef(g.Label,g.nov) or 0:>9.3f}{ef(g.Label,g.nchar) or 0:>8.3f}{(gz or 0):>8.3f}"
        if "margem" in g:
            line += f"{ef(g.Label,g.margem) or 0:>8.3f}"
        print(line)
    print(f"{'GLOB':<8}{'':>6}{ef(R.Label,R.nov):>9.3f}{ef(R.Label,R.nchar):>8.3f}"
          + (f"{ef(R.Label,R.gz):>8.3f}" if "gz" in R else f"{'':>8}")
          + (f"{ef(R.Label,R.margem):>8.3f}" if "margem" in R else ""))

    print("\n== emparelhado por comprimento (novidade vs nchar) ==")
    for h, g in R.groupby("Computer"):
        pr = pares_por_comprimento(g)
        if len(pr) < 20:
            print(f"   {str(h)[9:13]}: poucos pares ({len(pr)})"); continue
        ai = [p[0] for p in pr]; bi = [p[1] for p in pr]
        yy = np.r_[np.ones(len(ai)), np.zeros(len(bi))]
        nn = np.r_[g.loc[ai, "nov"].values, g.loc[bi, "nov"].values]
        ch = np.r_[g.loc[ai, "nchar"].values, g.loc[bi, "nchar"].values]
        print(f"   {str(h)[9:13]}: pares={len(pr)} | novidade {ef(yy,nn):.3f} | nchar {ef(yy,ch):.3f}")

    if "margem" in R.columns:
        thr = np.percentile(R[R.Label == 0].nov.values, args.percentil)
        perd = R[(R.Label == 1) & (R.margem <= 0)]
        rec_m = ((R.Label == 1) & (R.margem > 0)).sum() / max((R.Label == 1).sum(), 1)
        disp = (R.margem > 0) | (R.nov > thr)
        rec_c = ((R.Label == 1) & disp).sum() / max((R.Label == 1).sum(), 1)
        esp_m = ((R.Label == 0) & (R.margem <= 0)).sum() / max((R.Label == 0).sum(), 1)
        esp_c = ((R.Label == 0) & ~disp).sum() / max((R.Label == 0).sum(), 1)
        print(f"\n== COMBINAÇÃO: modelo OU (novidade > percentil {args.percentil:.0f} da baseline) ==")
        print(f"   limiar de novidade = {thr:.3f}")
        print(f"   dos {len(perd)} ataques perdidos pelo modelo, a novidade apanha "
              f"{(perd.nov>thr).mean()*100:.0f}%  (FP nos benignos: {(R[R.Label==0].nov>thr).mean()*100:.1f}%)")
        print(f"   recall  : {rec_m*100:.1f}% -> {rec_c*100:.1f}%")
        print(f"   especif.: {esp_m*100:.1f}% -> {esp_c*100:.1f}%")

    if args.saida:
        cols = [c for c in ["Computer", "Label", "nchar", "gz", "margem", "nov"] if c in R.columns]
        Path(args.saida).parent.mkdir(parents=True, exist_ok=True)
        R[cols].to_csv(args.saida, index=False, encoding="utf-8")
        print(f"\n[*] scores escritos: {args.saida}")


if __name__ == "__main__":
    main()
