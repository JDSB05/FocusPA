# -*- coding: utf-8 -*-
"""
flag_assinatura_inferencia.py — a assinatura dura como sinal do 1.º estágio
===========================================================================

O QUE MEDE
----------
Descoberta de 2026-08-02 (`analises/recall_novidade_host.md`): o recall de 52 % do LogLLM
no OpTC não é, na maior parte, limite de representação — é **diluição**. Os ataques
perdidos contêm um IoC (ex.: `EventID 1 | powershell`) afogado em 1-2 eventos entre 128, e
o pooling da janela lava-o. Uma flag de assinatura dura apanha-o.

Este script mede o lever correto: recall/especificidade de **"o modelo dispara OU a janela
tem assinatura dura"** contra o modelo sozinho — com as assinaturas calculadas do modo
CERTO (sobre os campos do evento cru, via `assinaturas.texto_dos_eventos`), NÃO sobre a
coluna Content (a tua armadilha de 2026-07-31: no Content a regex `EventID 8\\b` e outras
não casam, dá números falsos).

PORQUÊ REUTILIZAR E NÃO REESCREVER
-----------------------------------
Reutiliza o leitor e o janelamento da `ingestao.py` (constantes `TAM_JANELA/PASSO/
MIN_PARCIAL`, `serializar_evento`, `limitar_evento`) e o `assinaturas.procurar`. O
`registo` que a ingestão constrói já tem as chaves canónicas (`EventID`, `Image`,
`CommandLine`, ...) que o `texto_dos_eventos` procura — por isso as assinaturas são as
MESMAS que o `rotular_rca.py` aplica. O Content produzido aqui é idêntico ao do
`janelas.csv`; o script junta por Content ao conjunto de avaliação e **reporta a cobertura
da junção** — se não for ~100 %, o janelamento divergiu e o número é inválido (paridade
auto-verificada).

USO
---
    # 1) precisa da MESMA pasta de logs que alimentou a migração OpTC (saída do
    #    adaptador_optc / os CSV/JSONL ingeridos)
    # 2) e de um CSV de avaliação com Content, Label e margem do modelo
    #    (avaliacao_cap150.csv já tem; para o universo completo, gerar a margem com
    #     pontuar_checkpoint.py sobre janelas_pontuadas.csv)

    python scripts/experiencias/flag_assinatura_inferencia.py \\
        --logs D:\\optc\\adaptado_dia23 \\
        --avaliacao analises/migracao_optc_20260731/avaliacao_cap150.csv \\
        --saida analises/rehearsal/assinatura_operacional.csv

Correr com PYTHONUTF8=1. É CPU — não precisa de GPU nem do ES.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

RAIZ = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(RAIZ / "migracao"))

# reutilização do pipeline — mesmas funções, mesmas constantes
from comum import (SEP, TAM_JANELA, PASSO, MIN_PARCIAL,  # noqa: E402
                   serializar_evento, limitar_evento)
from ingestao import _ler_ficheiro, mapear_colunas, EXTENSOES  # noqa: E402
from assinaturas import procurar  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def ler_por_host(pasta, canal):
    """Réplica fiel do leitor da ingestao, mas MANTÉM o registo cru por evento."""
    ficheiros = sorted(p for p in Path(pasta).rglob("*") if p.suffix.lower() in EXTENSOES)
    if not ficheiros:
        sys.exit(f"[erro] nenhum ficheiro {sorted(EXTENSOES)} em {pasta}")
    por_host = {}
    lidos = validos = sem_tempo = fora_canal = 0
    for fich in ficheiros:
        for bloco in _ler_ficheiro(fich):
            lidos += len(bloco)
            mapa = mapear_colunas(bloco.columns)
            if "Computer" not in mapa:
                continue
            if canal and "Channel" in mapa:
                antes = len(bloco)
                bloco = bloco[bloco[mapa["Channel"]].astype(str)
                              .str.contains(canal, case=False, na=False)]
                fora_canal += antes - len(bloco)
                if bloco.empty:
                    continue
            bloco = bloco.reset_index(drop=True)
            tempos = (pd.to_datetime(bloco[mapa["SystemTime"]], errors="coerce", format="mixed")
                      if "SystemTime" in mapa else pd.Series([pd.NaT] * len(bloco)))
            rotulos = (pd.to_numeric(bloco[mapa["Label"]], errors="coerce").fillna(0)
                       if "Label" in mapa else pd.Series([0] * len(bloco)))
            for pos, (_, linha) in enumerate(bloco.iterrows()):
                registo = {can: linha[col] for can, col in mapa.items() if col in linha}
                frase = limitar_evento(serializar_evento(registo))
                if not frase:
                    continue
                ts = tempos.iloc[pos]
                if pd.isna(ts):
                    sem_tempo += 1
                    ts = pd.Timestamp("1970-01-01") + pd.Timedelta(seconds=validos)
                host = str(registo.get("Computer") or "?")
                # guarda frase (p/ Content), label e o REGISTO cru (p/ assinaturas)
                por_host.setdefault(host, []).append((ts, frase, int(bool(rotulos.iloc[pos])), registo))
                validos += 1
            print(f"   ... {lidos} lidas, {validos} úteis", end="\r")
    print(f"\n   {validos} eventos úteis em {len(por_host)} anfitriões"
          + (f" ({fora_canal} fora do canal)" if fora_canal else "")
          + (f" ({sem_tempo} sem timestamp)" if sem_tempo else ""))
    return por_host


def indices_janela(n):
    """Índices IDÊNTICOS ao _janelar da ingestao."""
    idx = []
    if n < TAM_JANELA:
        if n > MIN_PARCIAL:
            idx.append((0, n))
        return idx
    ultimo = -1
    for i in range(0, n - TAM_JANELA + 1, PASSO):
        idx.append((i, i + TAM_JANELA)); ultimo = i
    resto = ultimo + TAM_JANELA
    if n - resto > MIN_PARCIAL:
        idx.append((resto, n))
    return idx


def construir(por_host):
    linhas = []
    for host, regs in sorted(por_host.items()):
        regs.sort(key=lambda r: r[0])
        frases = [r[1] for r in regs]; labels = [r[2] for r in regs]
        crus = [r[3] for r in regs]
        for i0, i1 in indices_janela(len(regs)):
            sigs = procurar(crus[i0:i1])          # <- sobre os eventos CRUS, o modo certo
            linhas.append({
                "Content": SEP.join(frases[i0:i1]),
                "Label": 1 if any(labels[i0:i1]) else 0,
                "Computer": host,
                "tem_assinatura": int(bool(sigs)),
                "assinaturas": ",".join(sigs),
            })
    df = pd.DataFrame(linhas).drop_duplicates(subset="Content", keep="first").reset_index(drop=True)
    return df


def medir(df_sig, avaliacao):
    av = pd.read_csv(avaliacao)
    for c in ("Content", "Label", "margem"):
        if c not in av.columns:
            sys.exit(f"[erro] o CSV de avaliação precisa da coluna {c}")
    m = av.merge(df_sig[["Content", "tem_assinatura", "assinaturas"]], on="Content", how="left")
    cob = m.tem_assinatura.notna().mean()
    print(f"\n== cobertura da junção por Content (paridade do janelamento): {cob*100:.1f} % ==")
    if cob < 0.98:
        print("   [AVISO] cobertura < 98 % — o janelamento divergiu; o número abaixo é suspeito.")
    m["tem_assinatura"] = m.tem_assinatura.fillna(0).astype(int)

    y = m.Label.values.astype(int)
    pred_m = (m.margem.values > 0)
    pred_c = pred_m | (m.tem_assinatura.values == 1)

    def rec_esp(pred):
        rec = ((y == 1) & pred).sum() / max((y == 1).sum(), 1)
        esp = ((y == 0) & ~pred).sum() / max((y == 0).sum(), 1)
        return rec, esp
    rm, em = rec_esp(pred_m); rc, ec = rec_esp(pred_c)
    print("\n== 'modelo' vs 'modelo OU assinatura dura' ==")
    print(f"   modelo          : recall {rm*100:5.1f}% | especif {em*100:5.1f}%")
    print(f"   modelo+assinat. : recall {rc*100:5.1f}% | especif {ec*100:5.1f}%")
    # o que a assinatura recupera dos ataques que o modelo perde, e o que custa
    perd = (y == 1) & ~pred_m
    print(f"\n   ataques perdidos pelo modelo: {perd.sum()}")
    print(f"   desses, com assinatura dura : {(perd & (m.tem_assinatura.values==1)).sum()} "
          f"({(m.tem_assinatura.values[perd]==1).mean()*100:.0f}%)")
    fp_novos = (y == 0) & ~pred_m & (m.tem_assinatura.values == 1)
    print(f"   FP novos introduzidos pela assinatura em benignos: {fp_novos.sum()} "
          f"({fp_novos.sum()/max((y==0).sum(),1)*100:.2f}%)")
    if "Computer" in m.columns:
        print("\n   por host (recall modelo -> +assinatura | especif):")
        for h, g in m.groupby("Computer"):
            gy = g.Label.values.astype(int); gpm = g.margem.values > 0
            gpc = gpm | (g.tem_assinatura.values == 1)
            r0 = ((gy==1)&gpm).sum()/max((gy==1).sum(),1); r1=((gy==1)&gpc).sum()/max((gy==1).sum(),1)
            e1 = ((gy==0)&~gpc).sum()/max((gy==0).sum(),1)
            print(f"      {str(h)[9:13]:<6} {r0*100:5.1f}% -> {r1*100:5.1f}% | esp {e1*100:5.1f}%")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True, help="pasta dos logs ingeridos (mesma da migração)")
    ap.add_argument("--avaliacao", default=None, help="CSV com Content, Label, margem (mede o lever)")
    ap.add_argument("--canal", default="sysmon", help="filtro de canal (default sysmon; '' desliga)")
    ap.add_argument("--saida", default=None, help="CSV com Content, Label, tem_assinatura, assinaturas")
    args = ap.parse_args()

    print("[*] a ler e janelar (reutiliza ingestao + assinaturas)...")
    por_host = ler_por_host(args.logs, args.canal)
    df = construir(por_host)
    print(f"[*] {len(df)} janelas | com assinatura dura: {int(df.tem_assinatura.sum())} "
          f"({df.tem_assinatura.mean()*100:.1f}%)")

    if args.saida:
        Path(args.saida).parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(args.saida, index=False, encoding="utf-8")
        print(f"[*] escrito: {args.saida}")

    if args.avaliacao:
        medir(df, args.avaliacao)


if __name__ == "__main__":
    main()
