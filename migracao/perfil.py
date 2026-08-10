"""
perfil.py — FASE 1: período de recolha limpa, por anfitrião
============================================================

O QUE FAZ
---------
Divide as janelas de cada anfitrião em duas partes cronológicas:
  LIMPO      — o início da recolha, que serve para aprender o normal daquela máquina;
  OPERACIONAL— o resto, que vai ser pontuado e, se preciso, investigado.

E produz o perfil de cada máquina: quantas janelas, quantos comportamentos distintos,
como se distribui a razão de compressão.

PORQUE ASSIM
------------
- **Corte temporal, não aleatório.** Aprender o normal com janelas do futuro é fuga de
  informação; em produção só existe passado.
- **Por anfitrião.** Cada máquina tem o seu normal — foi isso que as medições de
  2026-07-28 mostraram (o cenário "próprio" melhora com canonicalização, o
  "transferido" não). Um perfil global não serviria nenhuma máquina em particular.
- **A fração limpa é uma suposição declarada, não uma verdade.** Ninguém garante que o
  período inicial não tem ataques. Por isso o perfil assinala caudas suspeitas em vez
  de as apagar: a decisão fica com quem opera, e fica registada.

PORQUE NÃO
----------
Não se usa a coluna Label para escolher o período limpo, mesmo quando ela existe: numa
empresa nova não existiria, e um protótipo que dependa dela mede-se a si próprio.
"""

import numpy as np
import pandas as pd

from comum import escrever_json, estatisticas_janela

MIN_JANELAS_LIMPO = 40      # abaixo disto não se ajusta detetor próprio (fase 2)


def dividir_e_perfilar(df, pasta_perfis, fracao_limpa=0.6):
    """Marca cada janela como 'limpo'/'operacional' e escreve um perfil por anfitrião.

    Devolve também o REPERTÓRIO DE ROTINA de cada máquina: o conjunto de assinaturas de
    evento vistas no período limpo. É contra ele que se mede o que é novidade — e é a
    novidade, não a janela inteira, que decide se vale a pena investigar (fase 4).
    """
    df = df.sort_values(["Computer", "ts_inicio"]).reset_index(drop=True)
    df["periodo"] = "operacional"
    perfis, alarmes, rotina = {}, [], {}

    for host, g in df.groupby("Computer"):
        corte = max(1, int(len(g) * fracao_limpa))
        idx_limpo = g.index[:corte]
        df.loc[idx_limpo, "periodo"] = "limpo"

        rotina[host] = set()
        for s in g.loc[idx_limpo, "sig_eventos"].astype(str):
            rotina[host].update(s.split())

        est = pd.DataFrame([estatisticas_janela(c) for c in g["Content"]])
        gz = est["razao_gzip"].values
        gz_limpo = gz[:corte]

        # novidade por janela operacional: assinaturas de evento nunca vistas no limpo
        novidade = []
        for s in g.iloc[corte:]["sig_eventos"].astype(str):
            novidade.append(len(set(s.split()) - rotina[host]))
        novidade = np.array(novidade) if novidade else np.array([0])

        perfil = {
            "anfitriao": host,
            "janelas_total": int(len(g)),
            "janelas_limpo": int(corte),
            "janelas_operacional": int(len(g) - corte),
            "comportamentos_distintos": int(g["assinatura_janela"].nunique()),
            "fator_repeticao": round(len(g) / max(g["assinatura_janela"].nunique(), 1), 2),
            "repertorio_rotina": int(len(rotina[host])),
            "novidade_por_janela": {
                "mediana": float(np.median(novidade)),
                "p90": float(np.percentile(novidade, 90)),
                "janelas_sem_novidade": int((novidade == 0).sum()),
            },
            "primeiro_evento": str(g["ts_inicio"].min()),
            "ultimo_evento": str(g["ts_fim"].max()),
            "gzip_limpo": {
                "mediana": float(np.median(gz_limpo)),
                "p90": float(np.percentile(gz_limpo, 90)),
                "p95": float(np.percentile(gz_limpo, 95)),
                "p99": float(np.percentile(gz_limpo, 99)),
                "max": float(gz_limpo.max()),
            },
            "apto_detetor_proprio": bool(corte >= MIN_JANELAS_LIMPO),
        }

        # cauda suspeita: janelas do período "limpo" muito acima do seu próprio p95
        limite = perfil["gzip_limpo"]["p95"] * 1.15
        suspeitas = int((gz_limpo > limite).sum())
        perfil["janelas_limpo_suspeitas"] = suspeitas
        if suspeitas > max(3, 0.02 * corte):
            alarmes.append(f"{host}: {suspeitas} janelas do período limpo acima de "
                           f"1,15×p95 — verificar se o período está mesmo limpo")
        if not perfil["apto_detetor_proprio"]:
            alarmes.append(f"{host}: só {corte} janelas limpas (<{MIN_JANELAS_LIMPO}) "
                           f"— vai usar o piso trivial como detetor")

        perfis[host] = perfil
        escrever_json(pasta_perfis / f"perfil_{host.replace('.', '_')}.json", perfil)
        print(f"   {host:<38} limpo={corte:>5}  operacional={len(g)-corte:>5}  "
              f"rotina={len(rotina[host]):>6} comportamentos  "
              f"novidade/janela: mediana {perfil['novidade_por_janela']['mediana']:.0f}")

    if alarmes:
        print("\n   ALARMES:")
        for a in alarmes:
            print(f"     - {a}")
    return df, perfis, alarmes, rotina
