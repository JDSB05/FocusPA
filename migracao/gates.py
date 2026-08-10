"""
gates.py — FASE 3: os travões antes de gastar GPU
==================================================

Três verificações automáticas sobre o corpus da empresa. Se falharem, treinar um modelo
em cima destes dados é deitar GPU fora — e, pior, produz um número que parece bom e não
generaliza.

  G1. ATALHO DE AMBIENTE. Consegue-se adivinhar QUE MÁQUINA é só pelo texto da janela?
      Se sim, um modelo treinado neste corpus pode minimizar o erro aprendendo o
      inventário de software em vez de comportamento. Medido no LMD: 98,1 %, e resiste
      à canonicalização — o atalho está nos nomes do software instalado.
      Citação para a tese: Arp et al., USENIX Security 2022 (correlações espúrias).

  G2. PISO TRIVIAL. Regista a AUC das estatísticas triviais por anfitrião. Sem rótulos
      não há AUC — nesse caso regista a distribuição, para a fase 7 comparar. Nunca se
      reporta um modelo sem este número ao lado.

  G3. COBERTURA. Percentagem de máquinas com detetor próprio. Muitas máquinas em
      fallback significa que o período de recolha limpa foi curto de mais.

PORQUE SÃO GATES E NÃO AVISOS
------------------------------
Porque o custo de os ignorar mede-se em dias de GPU e num capítulo de tese que não se
sustenta na defesa. Um aviso ignora-se; um gate obriga a uma decisão consciente.
"""

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score

from comum import auc, matriz_estatisticas

MAX_ATALHO = 0.50        # exatidão máxima aceitável a prever o anfitrião
MAX_SOBREPOSICAO = 0.30  # sobreposição máxima entre termos do anfitrião e da classe
MAX_FALLBACK = 0.20      # fração máxima de máquinas sem detetor próprio
MAX_POR_HOST = 600       # amostra equilibrada por anfitrião
N_TOPO = 30


def _g1_atalho(df):
    hosts = [h for h, g in df.groupby("Computer") if len(g) >= 30]
    if len(hosts) < 2:
        return {"aplicavel": False,
                "motivo": "menos de 2 anfitriões com janelas suficientes"}

    amostra = pd.concat([g.sample(min(len(g), MAX_POR_HOST), random_state=0)
                         for h, g in df.groupby("Computer") if h in hosts])
    vec = TfidfVectorizer(max_features=5000, lowercase=True)
    X = vec.fit_transform(amostra["Content"].astype(str))
    acc = float(cross_val_score(LogisticRegression(max_iter=1000), X,
                                amostra["Computer"], cv=3).mean())

    termos = np.array(vec.get_feature_names_out())
    m_host = LogisticRegression(max_iter=1000).fit(X, amostra["Computer"])
    topo_host = termos[np.argsort(-np.abs(m_host.coef_).sum(axis=0))[:N_TOPO]]

    resultado = {"aplicavel": True, "exatidao_anfitriao": acc,
                 "acaso_uniforme": 1.0 / len(hosts),
                 "termos_do_atalho": list(topo_host[:12]),
                 "limite": MAX_ATALHO}

    # sobreposição com os termos da classe só é calculável se houver rótulos
    if amostra["Label"].nunique() > 1:
        m_lbl = LogisticRegression(max_iter=1000).fit(X, amostra["Label"])
        topo_lbl = set(termos[np.argsort(-np.abs(m_lbl.coef_).sum(axis=0))[:N_TOPO]])
        comuns = set(topo_host) & topo_lbl
        resultado["sobreposicao_atalho_classe"] = len(comuns) / N_TOPO
        resultado["termos_comuns"] = sorted(comuns)[:10]

    # Sem rótulos não há sobreposição atalho/classe para calcular — e nesse caso o
    # gate decide só pela exatidão. (Bug apanhado no ensaio com o APT29: o valor por
    # omissão 0.0 fazia a segunda condição passar sempre, e um atalho de 87 % passava.)
    if "sobreposicao_atalho_classe" in resultado:
        resultado["passa"] = bool(acc <= MAX_ATALHO or
                                  resultado["sobreposicao_atalho_classe"] <= MAX_SOBREPOSICAO)
    else:
        resultado["passa"] = bool(acc <= MAX_ATALHO)
    return resultado


def _g2_piso(df):
    por_host, global_ = {}, {}
    for host, g in df.groupby("Computer"):
        est = matriz_estatisticas(g["Content"].astype(str).tolist())
        registo = {"gzip_mediana": float(np.median(est[:, 0])),
                   "gzip_p95": float(np.percentile(est[:, 0], 95))}
        if g["Label"].nunique() > 1:
            y = g["Label"].values.astype(int)
            registo["auc_gzip"] = auc(y, est[:, 0])
            registo["auc_frac_distintos"] = auc(y, est[:, 1])
        por_host[host] = registo
    aucs = [v["auc_gzip"] for v in por_host.values() if "auc_gzip" in v]
    if aucs:
        efetivas = [max(a, 1 - a) for a in aucs]
        global_ = {"piso_min": float(min(efetivas)), "piso_max": float(max(efetivas))}
    return {"aplicavel": True, "por_anfitriao": por_host, **global_,
            "passa": True, "nota": "informativo: define o piso que o modelo tem de bater"}


def _g3_cobertura(resumo_detetores):
    total = len(resumo_detetores)
    fallback = sum(1 for r in resumo_detetores if r["tipo"] == "trivial")
    frac = fallback / max(total, 1)
    return {"aplicavel": True, "anfitrioes": total, "em_fallback": fallback,
            "fracao_fallback": frac, "limite": MAX_FALLBACK,
            "passa": bool(frac <= MAX_FALLBACK)}


MIN_CONCORDANCIA = 0.20   # correlação mínima entre o detetor e o piso trivial


def _g4_concordancia(resumo_detetores):
    """O detetor concorda com o piso trivial? Único alarme possível SEM rótulos.

    Se o detetor de uma classe ordena as janelas ao contrário do gzip, aprendeu
    outra coisa que não anomalia. A causa habitual é o período tido por limpo estar
    contaminado: se a máquina esteve comprometida durante a recolha inicial, o
    detetor aprende o ataque como normal e passa a assinalar a rotina.
    """
    com = [r for r in resumo_detetores if "concordancia_spearman" in r]
    if not com:
        return {"aplicavel": False, "motivo": "nenhum detetor de uma classe com "
                                              "janelas operacionais suficientes"}
    suspeitos = [r["anfitriao"] for r in com
                 if r["concordancia_spearman"] < MIN_CONCORDANCIA]
    return {"aplicavel": True,
            "por_anfitriao": {r["anfitriao"]: round(r["concordancia_spearman"], 3)
                              for r in com},
            "anfitrioes_suspeitos": suspeitos, "limite": MIN_CONCORDANCIA,
            "passa": not suspeitos,
            "interpretacao": ("período limpo possivelmente contaminado nos anfitriões "
                              "listados" if suspeitos else "detetor e piso concordam")}


def correr(df, resumo_detetores):
    gates = {"G1_atalho": _g1_atalho(df),
             "G2_piso_trivial": _g2_piso(df),
             "G3_cobertura": _g3_cobertura(resumo_detetores),
             "G4_concordancia": _g4_concordancia(resumo_detetores)}

    g1 = gates["G1_atalho"]
    if g1.get("aplicavel"):
        print(f"   G1 atalho     : prever o anfitrião {g1['exatidao_anfitriao']*100:.1f}% "
              f"(acaso {g1['acaso_uniforme']*100:.1f}%, limite {MAX_ATALHO*100:.0f}%) "
              f"-> {'PASSA' if g1['passa'] else 'FALHA'}")
        print(f"                   termos: {', '.join(g1['termos_do_atalho'][:8])}")
    else:
        print(f"   G1 atalho     : não aplicável ({g1['motivo']})")

    g2 = gates["G2_piso_trivial"]
    if "piso_min" in g2:
        print(f"   G2 piso gzip  : AUC efetiva {g2['piso_min']:.3f}–{g2['piso_max']:.3f} "
              f"(informativo)")
    else:
        print("   G2 piso gzip  : sem rótulos — registada só a distribuição")

    g3 = gates["G3_cobertura"]
    print(f"   G3 cobertura  : {g3['em_fallback']}/{g3['anfitrioes']} em fallback "
          f"({g3['fracao_fallback']*100:.0f}%, limite {MAX_FALLBACK*100:.0f}%) "
          f"-> {'PASSA' if g3['passa'] else 'FALHA'}")

    g4 = gates["G4_concordancia"]
    if g4.get("aplicavel"):
        print(f"   G4 concordância: rho detetor×piso "
              f"{ {k: v for k, v in g4['por_anfitriao'].items()} } "
              f"-> {'PASSA' if g4['passa'] else 'FALHA'}")
        if not g4["passa"]:
            print(f"                   {g4['interpretacao']}: "
                  f"{', '.join(g4['anfitrioes_suspeitos'])}")
    else:
        print(f"   G4 concordância: não aplicável ({g4['motivo']})")

    gates["veredicto"] = all(g.get("passa", True) for g in gates.values()
                             if isinstance(g, dict))
    return gates
