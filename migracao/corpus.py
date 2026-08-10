"""
corpus.py — FASE 6: dos veredictos do RCA para um conjunto de treino
=====================================================================

O QUE FAZ
---------
Junta três fontes de rótulo, com proveniência declarada em cada linha:

  rca         — o representante que o RCA investigou e cujo veredicto passou o filtro
                de evidência. É o rótulo forte.
  propagado   — as outras janelas do MESMO grupo de novidade. Herdam o rótulo do
                representante porque são o mesmo comportamento repetido; nunca herda
                nada do balde "rotina", que é heterogéneo.
  limpo       — janelas do período de recolha limpa, rotuladas 0 por suposição. É o
                rótulo mais fraco dos três e por isso é opcional (`--sem-limpo`).

PORQUE PRECISA DAS TRÊS
-----------------------
O RCA só investiga o que o 1.º estágio assinala: sozinho, dá um corpus quase todo de
uma classe — exatamente a patologia que estragou o LMD (cada anfitrião quase mono-classe,
decisão 6). Os negativos do período limpo são o que garante as duas classes DENTRO de
cada máquina, que é a propriedade que falta ao LMD e que este ciclo produz de graça.

O SPLIT
-------
Temporal, dentro do período operacional de cada máquina: metade mais antiga treina,
metade mais recente avalia. É o cenário real (rotula-se o passado, opera-se no futuro)
e impede que uma janela e a sua sobreposta caiam dos dois lados. As janelas do período
limpo vão todas para treino, porque são anteriores a tudo.

O `Label` verdadeiro (do dataset) é copiado para uma coluna `Label_verdade` **que não
entra no treino**: serve só para medir, no fim, quanto é que os rótulos automáticos se
afastam da verdade — número que numa empresa real não existiria.
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import barra, consola_utf8, escrever_json  # noqa: E402
from fila import _grupo_por_novidade  # noqa: E402

# Auditoria do período limpo: acima desta fração de janelas da linha de base CONFIRMADAS
# como ataque (com assinatura dura), a máquina não serve como fonte de normais.
#
# O critério foi escolhido com os quatro casos medidos em 2026-07-29, cada um com a
# verdade conhecida só depois:
#
#   anfitrião                      confirmadas   não dispensadas   contaminação real
#   LAPTOP (ensaio)                    0 %             8 %               0 %
#   WIN-J23 (ensaio)                  17 %            50 %             100 %
#   WINDOWS10EVAL (ensaio)            33 %            83 %              83 %
#   WINDOWS10EVAL (recolha limpa)      0 %            42 %               0 %
#
# A taxa de NÃO DISPENSA parecia melhor com os três primeiros casos, mas o quarto
# mostrou que reprova uma linha de base genuinamente limpa: o "incerto" mede hesitação
# do modelo, não compromisso da máquina. A taxa de CONFIRMAÇÃO com evidência dura
# separa os quatro casos com um limiar de 10 %.
LIMITE_CONTAMINACAO = 0.10


def construir(base, incluir_limpo=True, max_limpo_por_host=400, coluna="rotulo",
              modo_propagacao="subconjunto", so_auditados=True):
    base = Path(base)
    janelas = pd.read_csv(base / "janelas" / "janelas_pontuadas.csv")
    rotulos = pd.read_csv(base / "fila" / "rotulos_rca.csv")
    aceites = rotulos[rotulos[coluna].astype(str).isin(["0", "1"])].copy()
    aceites["rotulo"] = aceites[coluna].astype(int)

    # O gate G4 mede, SEM rótulos, se o detetor de cada máquina concorda com o piso
    # trivial. Discordância = período limpo provavelmente contaminado. Nesses
    # anfitriões, tratar o período limpo como "tudo normal" envenena o corpus — foi
    # medido: com todos os anfitriões, a concordância dos rótulos com a verdade caiu
    # para 42 %. Portanto o corpus OBEDECE ao gate que o próprio pipeline produziu.
    suspeitos, reprovados = set(), set()
    caminho_gates = base / "gates.json"
    if caminho_gates.exists():
        import json
        g4 = json.loads(caminho_gates.read_text(encoding="utf-8")).get("G4_concordancia", {})
        suspeitos = set(g4.get("anfitrioes_suspeitos", []))
        if suspeitos:
            print(f"   anfitriões com período limpo suspeito (G4): {', '.join(suspeitos)}")
            print("   -> nesses, só entram como normais as janelas limpas que o próprio")
            print("      detetor pontua no quartil mais baixo (as mais claramente rotina)")

    # AUDITORIA DO PERÍODO LIMPO (estrato D): o RCA investigou uma amostra da linha de
    # base de cada máquina. Se confirmou ataques com evidência dura, a suposição
    # "o início da recolha é rotina" está errada nessa máquina — e usá-la como fonte de
    # normais envenena o corpus com a classe trocada. É o único teste desta suposição
    # que não precisa de rótulos.
    # A auditoria pode vir de duas origens, consoante como foi corrida: de um ficheiro
    # próprio (quando se investiga o estrato D em separado) ou das linhas
    # `D_auditoria_limpo` da fila principal, desde que o estrato passou a fazer parte
    # dela. Ler só a primeira deixaria a auditoria silenciosamente por aplicar — que é
    # precisamente a verificação da qual tudo o resto depende.
    caminho_aud = base / "fila" / "rotulos_auditoria_limpo.csv"
    auditoria = {}
    aud = None
    if caminho_aud.exists():
        aud = pd.read_csv(caminho_aud)
    elif "estrato" in rotulos.columns:
        d = rotulos[rotulos["estrato"] == "D_auditoria_limpo"]
        if len(d):
            aud = d
            print(f"   auditoria da linha de base lida da fila principal ({len(d)} janelas)")
    if aud is not None and len(aud):
        for host, g in aud.groupby("anfitriao"):
            dispensadas = int((g["rotulo"].astype(str) == "0").sum())
            confirmadas = int((g["rotulo"].astype(str) == "1").sum())
            taxa = confirmadas / max(len(g), 1)
            auditoria[host] = {"auditadas": len(g), "dispensadas": dispensadas,
                               "confirmadas": confirmadas, "taxa_confirmada": taxa,
                               "taxa_nao_dispensada": 1 - dispensadas / max(len(g), 1)}
            if taxa > LIMITE_CONTAMINACAO:
                reprovados.add(host)
        print("\n   auditoria do período limpo (estrato D):")
        for host, v in auditoria.items():
            estado = "REPROVA" if host in reprovados else "ok"
            print(f"      {host:<38} dispensa {v['dispensadas']}/{v['auditadas']} | "
                  f"confirma {v['confirmadas']} ({v['taxa_confirmada']*100:.0f} %) | "
                  f"não dispensada {v['taxa_nao_dispensada']*100:.0f} %  {estado}")
        if reprovados:
            print(f"   -> {len(reprovados)} anfitrião(ões) excluído(s) como fonte de normais")

    # repertório de rotina por anfitrião (recomputado: é determinístico)
    rotina = {}
    for host, g in janelas[janelas["periodo"] == "limpo"].groupby("Computer"):
        s = set()
        for v in g["sig_eventos"].astype(str):
            s.update(v.split())
        rotina[host] = s

    op = janelas[janelas["periodo"] == "operacional"].copy()
    op["grupo"] = [_grupo_por_novidade(s, rotina.get(h, set()))
                   for s, h in zip(op["sig_eventos"], op["Computer"])]

    linhas = []

    # 1. rótulos fortes (o representante investigado)
    #
    # Numa máquina cuja linha de base REPROVOU na auditoria, também não se colhem
    # normais do período operacional: se ela esteve comprometida durante a recolha
    # toda, uma dispensa do RCA ali não é evidência de normalidade — é a mesma
    # suposição falhada outra vez. Os ATAQUES confirmados nessa máquina continuam
    # a valer: esses têm assinatura dura a sustentá-los.
    descartados_reprovados = 0
    for _, r in aceites.iterrows():
        idx = int(r["indice_janela"])
        j = janelas.iloc[idx]
        if int(r["rotulo"]) == 0 and r["anfitriao"] in reprovados and so_auditados:
            descartados_reprovados += 1
            continue
        linhas.append({"Content": j["Content"], "Label": int(r["rotulo"]),
                       "Computer": j["Computer"], "ts_inicio": j["ts_inicio"],
                       "origem": "rca", "grupo": r["grupo"],
                       "Label_verdade": int(j["Label"])})

    # 2. propagação
    #
    # (a) IGUALDADE — mesma assinatura de novidade: é literalmente o mesmo
    #     comportamento repetido. Segura, mas rende pouco (medido: 1 janela extra em
    #     116 investigações), porque com 50 % de sobreposição os conjuntos raramente
    #     coincidem na íntegra.
    #
    # (b) SUBCONJUNTO — regra assimétrica, e é assimétrica por uma razão:
    #       NORMAL:  se tudo o que B tem de novo já estava em A, e A foi dispensada,
    #                B não traz nada que não tenha sido visto e dispensado.
    #       ATAQUE:  se tudo o que A tinha de novo está TAMBÉM em B, então a evidência
    #                que sustentou o veredicto de A está presente em B.
    #     Nos dois casos a direção da inclusão é a que preserva a evidência. A regra é
    #     validável: a concordância com a verdade é impressa por origem no resumo.
    investigados = set(aceites["indice_janela"].astype(int))
    novidade = {idx: set(str(s).split()) - rotina.get(h, set())
                for idx, s, h in zip(op.index, op["sig_eventos"], op["Computer"])}
    ja_propagado = set()

    for _, r in aceites[aceites["propagar"] & (aceites["grupo"] != "rotina")].iterrows():
        idx_ref = int(r["indice_janela"])
        if idx_ref not in novidade:
            continue
        ref = novidade[idx_ref]
        if not ref:
            continue
        candidatas = op[(op["Computer"] == r["anfitriao"])]
        for idx, j in candidatas.iterrows():
            if idx in investigados or idx in ja_propagado:
                continue
            nov = novidade[idx]
            if modo_propagacao == "grupo":
                casa = (nov == ref)
            elif int(r["rotulo"]) == 0:
                casa = bool(nov) and nov <= ref          # nada de novo além do dispensado
            else:
                casa = ref <= nov                        # contém a evidência confirmada
            if not casa:
                continue
            ja_propagado.add(idx)
            linhas.append({"Content": j["Content"], "Label": int(r["rotulo"]),
                           "Computer": j["Computer"], "ts_inicio": j["ts_inicio"],
                           "origem": "propagado", "grupo": r["grupo"],
                           "Label_verdade": int(j["Label"])})

    # 3. negativos do período limpo
    if incluir_limpo:
        import joblib
        limpo = janelas[janelas["periodo"] == "limpo"]
        for host, g in limpo.groupby("Computer"):
            if host in reprovados:
                continue          # linha de base comprometida: não é fonte de normais
            if host in suspeitos:
                caminho_det = base / "detetores" / host.replace(".", "_") / "detetor.joblib"
                if caminho_det.exists():
                    det = joblib.load(caminho_det)
                    s = det.pontuar(g["Content"].astype(str).tolist())
                    g = g.assign(_score=s)
                    g = g[g["_score"] <= pd.Series(s).quantile(0.25)]
                else:      # sem detetor não há como escolher: fica de fora
                    continue
            amostra = g.sample(min(len(g), max_limpo_por_host), random_state=0)
            for _, j in amostra.iterrows():
                linhas.append({"Content": j["Content"], "Label": 0,
                               "Computer": j["Computer"], "ts_inicio": j["ts_inicio"],
                               "origem": "limpo", "grupo": "periodo_limpo",
                               "Label_verdade": int(j["Label"])})

    if descartados_reprovados:
        print(f"   {descartados_reprovados} dispensas descartadas (máquina reprovada "
              f"na auditoria da linha de base)")
    df = pd.DataFrame(linhas).drop_duplicates(subset="Content", keep="first")

    # ------------------------------------------------------------------
    # Split temporal em TRÊS, dentro do período operacional de cada máquina.
    #
    # PORQUÊ TRÊS E NÃO DOIS: a partir do momento em que se comparam várias
    # configurações e se escolhe a melhor, o conjunto usado nessa escolha deixa de
    # ser uma medida imparcial — escolher pelo mesmo conjunto onde depois se reporta
    # é uma forma elegante de enganar-se a si próprio. A partição de SELEÇÃO existe
    # para decidir; a de TESTE é tocada uma única vez, no fim, para o número que se
    # reporta. Se só houver um modelo candidato, as duas são equivalentes.
    #
    # A ordem é cronológica (50 % / 25 % / 25 %) porque é o cenário real: rotula-se o
    # passado, decide-se no passado recente e opera-se no futuro.
    # ------------------------------------------------------------------
    # O corte é feito dentro de cada par (máquina, classe) e não sobre a máquina
    # inteira. Um corte puramente temporal parece mais puro, mas com poucas janelas
    # rotuladas produz partições com uma só classe — medido: a seleção ficou com as 12
    # janelas da máquina mista todas de ataque, e sem as duas classes não há AUC nenhuma
    # para calcular. Estratificar por classe mantém "treina no passado, avalia no
    # futuro" dentro de cada classe e garante que as partições são avaliáveis.
    #
    # O que se perde ao fazê-lo, e é preciso dizê-lo: os ataques de avaliação passam a
    # ser contemporâneos dos de treino, em vez de estritamente posteriores. Com um
    # punhado de exemplos de ataque, a alternativa não é um teste mais rigoroso — é não
    # haver teste.
    df["ts_inicio"] = pd.to_datetime(df["ts_inicio"], errors="coerce")
    treino, selecao, teste = [], [], []
    for host, g in df.groupby("Computer"):
        limpo = g[g["origem"] == "limpo"]
        if len(limpo):
            treino.append(limpo)          # a linha de base é anterior a tudo
        oper = g[g["origem"] != "limpo"]
        if not len(oper):
            continue
        for _, gc in oper.groupby("Label"):
            gc = gc.sort_values("ts_inicio")
            n = len(gc)
            i1, i2 = max(1, int(n * 0.5)), max(1, int(n * 0.75))
            treino.append(gc.iloc[:i1])
            if n >= 3:
                selecao.append(gc.iloc[i1:i2])
                teste.append(gc.iloc[i2:])
            elif n == 2:                  # com dois exemplos: um treina, um avalia
                teste.append(gc.iloc[i1:])

    df_tr = pd.concat(treino).reset_index(drop=True)
    df_se = pd.concat(selecao).reset_index(drop=True) if selecao else pd.DataFrame()
    df_te = pd.concat(teste).reset_index(drop=True) if teste else pd.DataFrame()
    # anti-fuga: nenhum Content repetido entre partições
    vistos = set(df_tr["Content"])
    if len(df_se):
        df_se = df_se[~df_se["Content"].isin(vistos)]
        vistos |= set(df_se["Content"])
    if len(df_te):
        df_te = df_te[~df_te["Content"].isin(vistos)]

    return df_tr, df_se, df_te, aceites


def main():
    consola_utf8()
    ap = argparse.ArgumentParser()
    ap.add_argument("--saida", default="saida_migracao")
    ap.add_argument("--sem-limpo", action="store_true", dest="sem_limpo")
    ap.add_argument("--max-limpo", type=int, default=400, dest="max_limpo")
    ap.add_argument("--rotulo", choices=["rotulo", "rotulo_fraco"], default="rotulo",
                    help="rotulo = só com assinatura dura (estrito); rotulo_fraco "
                         "aceita também pivot+causa-raiz")
    ap.add_argument("--sufixo", default="", help="sufixo da pasta de saída do corpus")
    ap.add_argument("--aceitar-reprovados", action="store_true", dest="aceitar_reprovados",
                    help="colher normais também de máquinas cuja linha de base reprovou "
                         "na auditoria (por omissão, não)")
    ap.add_argument("--propagacao", choices=["grupo", "subconjunto"], default="subconjunto",
                    help="grupo = só comportamento idêntico; subconjunto = regra de "
                         "inclusão assimétrica (ver docstring)")
    args = ap.parse_args()

    base = Path(args.saida)
    barra("FASE 6 — CORPUS DE TREINO A PARTIR DOS VEREDICTOS DO RCA")
    df_tr, df_se, df_te, aceites = construir(base, not args.sem_limpo, args.max_limpo,
                                             args.rotulo, args.propagacao,
                                             not args.aceitar_reprovados)

    pasta = base / (f"corpus{args.sufixo}" if args.sufixo else "corpus")
    pasta.mkdir(parents=True, exist_ok=True)
    df_tr.to_csv(pasta / "treino.csv", index=False)
    df_se.to_csv(pasta / "selecao.csv", index=False)
    df_te.to_csv(pasta / "teste.csv", index=False)

    def resumo(nome, d):
        if not len(d):
            print(f"   {nome}: vazio")
            return {}
        por_origem = d.groupby("origem")["Label"].agg(["count", "sum"]).to_dict("index")
        concord = float((d["Label"] == d["Label_verdade"]).mean())
        print(f"\n   {nome}: {len(d)} janelas | normais {int((d['Label']==0).sum())} | "
              f"ataque {int((d['Label']==1).sum())}")
        for origem, v in por_origem.items():
            print(f"      {origem:<12} {v['count']:>5} janelas ({int(v['sum'])} ataque)")
        print(f"      concordância dos rótulos automáticos com a verdade: {concord*100:.1f} %")
        for host, g in d.groupby("Computer"):
            print(f"      {host:<38} {len(g):>5} ({int((g['Label']==1).sum())} ataque)")
        return {"n": len(d), "por_origem": {k: int(v["count"]) for k, v in por_origem.items()},
                "concordancia_verdade": concord}

    meta = {"treino": resumo("TREINO", df_tr),
            "selecao": resumo("SELEÇÃO (decidir entre configurações)", df_se),
            "teste": resumo("TESTE (tocado uma só vez, no fim)", df_te),
            "investigacoes_aceites": int(len(aceites))}
    escrever_json(pasta / "corpus.json", meta)
    print(f"\n   {pasta / 'treino.csv'}\n   {pasta / 'teste.csv'}")


if __name__ == "__main__":
    main()
