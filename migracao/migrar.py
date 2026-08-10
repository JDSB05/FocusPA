"""
migrar.py — protótipo de adaptação do Focuspa a uma empresa nova
=================================================================

UM COMANDO, QUATRO FASES
------------------------
    python migracao/migrar.py --logs <pasta_com_logs> --saida <pasta_de_saida>

    FASE 0  ingestão      pasta de logs (CSV/JSON/JSONL) -> janelas do Focuspa
    FASE 1  perfil        corte temporal: período limpo vs operacional, por máquina
    FASE 2  detetores     um detetor de uma classe por máquina, calibrado sem rótulos
    FASE 3  gates         atalho de ambiente, piso trivial, cobertura
    FASE 4  fila          o que vale a pena mandar ao RCA investigar

O QUE ESTE PROTÓTIPO **NÃO** FAZ (e é deliberado)
--------------------------------------------------
- **Não corre o RCA.** A fase 5 precisa da GPU em exclusivo (com o daemon ligado, o
  WDDM derrama para RAM partilhada e a geração cai de 186,7 para 0,9 tok/s, em
  silêncio). O que este script entrega é a FILA — a decisão de gastar horas de GPU
  fica com quem opera, e com a estimativa de horas em cima da mesa.
- **Não treina o LoRA.** Sem rótulos do RCA não há corpus para treinar; e a fase 7 do
  plano exige gates passados antes de gastar GPU.
- **Não toca em nada do pipeline de serviço.** Importa `soc_investigator.py` e
  `gerar_janelas_lmd.py` para garantir formato idêntico, e não escreve fora da pasta
  de saída.

Tudo o que corre aqui é CPU e pode correr com o daemon ligado.
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from comum import barra, consola_utf8, escrever_json, pastas_saida  # noqa: E402
import fila as fase_fila           # noqa: E402
import gates as fase_gates         # noqa: E402
import ingestao as fase_ingestao   # noqa: E402
import perfil as fase_perfil       # noqa: E402
from detetor import ajustar_todos  # noqa: E402


def relatorio(caminho, meta, perfis, resumo_det, gates, stats_fila, alarmes, segundos):
    """Relatório humano — é isto que se lê a seguir, não os JSON."""
    L = []
    L.append("# Migração para empresa nova — relatório do protótipo\n")
    L.append(f"> Gerado em {time.strftime('%Y-%m-%d %H:%M')} · "
             f"{segundos:.0f} s · fonte: `{meta['pasta_logs']}`\n")

    L.append("\n## Fase 0 — ingestão\n")
    L.append(f"- ficheiros lidos: **{meta['ficheiros']}** · linhas: {meta['linhas_lidas']}")
    L.append(f"- eventos úteis: **{meta['eventos_uteis']}** em "
             f"{len(meta['anfitrioes'])} anfitriões")
    L.append(f"- janelas: **{meta['janelas']}** "
             f"(removidas {meta['janelas_duplicadas_removidas']} duplicadas)")
    L.append(f"- paridade com o janelamento de produção: "
             f"**{'OK' if meta['paridade_producao'] else 'FALHOU'}**")
    L.append(f"- rótulos externos presentes: "
             f"{'sim (usados só para validar)' if meta['tem_rotulos_externos'] else 'não'}")

    L.append("\n## Fase 1 — período de recolha limpa\n")
    L.append("| anfitrião | limpo | operacional | repertório de rotina | novidade "
             "mediana/janela | janelas sem novidade |")
    L.append("|---|---|---|---|---|---|")
    for h, pf in perfis.items():
        nv = pf["novidade_por_janela"]
        L.append(f"| {h} | {pf['janelas_limpo']} | {pf['janelas_operacional']} | "
                 f"{pf['repertorio_rotina']} | {nv['mediana']:.0f} | "
                 f"{nv['janelas_sem_novidade']} |")

    L.append("\n## Fase 2 — detetores de uma classe\n")
    tem_auc = any("auc_detetor" in r for r in resumo_det)
    cab = "| anfitrião | tipo | limiar | sinalizadas | concordância c/ piso (rho) |"
    sep = "|---|---|---|---|---|"
    if tem_auc:
        cab += " AUC detetor | AUC piso gzip | bate o piso? |"
        sep += "---|---|---|"
    L.append(cab)
    L.append(sep)
    for r in resumo_det:
        rho = r.get("concordancia_spearman")
        linha = (f"| {r['anfitriao']} | {r['tipo']} | {r['limiar']:.4f} | "
                 f"{r['taxa_sinalizacao']*100:.1f}% | "
                 f"{f'{rho:+.2f}' if rho is not None else '—'} |")
        if tem_auc:
            if "auc_detetor" in r:
                aviso = "" if r.get("auc_fiavel", True) else \
                    f" ⚠️ só {min(r['n_benignas'], r['n_ataque'])} janelas da classe menor"
                linha += (f" {r['auc_detetor']:.4f}{aviso} | {r['auc_piso_gzip']:.4f} | "
                          f"{'sim' if r['bate_piso'] else '**NÃO**'} |")
            else:
                linha += " — | — | — |"
        L.append(linha)
    if tem_auc:
        L.append("\n> A coluna do piso só existe porque estes dados têm rótulos. Numa "
                 "empresa real não existiria — e é por isso que o piso gzip, que não "
                 "precisa de rótulos, é o controlo certo.")

    L.append("\n## Fase 3 — gates\n")
    g1 = gates["G1_atalho"]
    if g1.get("aplicavel"):
        L.append(f"- **G1 atalho de ambiente**: prever o anfitrião pelo texto = "
                 f"**{g1['exatidao_anfitriao']*100:.1f}%** "
                 f"(acaso {g1['acaso_uniforme']*100:.1f}%) → "
                 f"{'PASSA' if g1['passa'] else '**FALHA**'}")
        L.append(f"  - termos do atalho: `{'`, `'.join(g1['termos_do_atalho'][:10])}`")
        if "sobreposicao_atalho_classe" in g1:
            L.append(f"  - sobreposição atalho/classe: "
                     f"{g1['sobreposicao_atalho_classe']*100:.0f}%")
    else:
        L.append(f"- **G1 atalho**: não aplicável ({g1.get('motivo')})")
    g2 = gates["G2_piso_trivial"]
    if "piso_min" in g2:
        L.append(f"- **G2 piso trivial**: AUC efetiva do gzip "
                 f"{g2['piso_min']:.3f}–{g2['piso_max']:.3f} (informativo)")
    else:
        L.append("- **G2 piso trivial**: sem rótulos; registada a distribuição por máquina")
    g3 = gates["G3_cobertura"]
    L.append(f"- **G3 cobertura**: {g3['em_fallback']}/{g3['anfitrioes']} máquinas em "
             f"fallback → {'PASSA' if g3['passa'] else '**FALHA**'}")
    g4 = gates["G4_concordancia"]
    if g4.get("aplicavel"):
        L.append(f"- **G4 concordância detetor×piso**: "
                 f"{g4['por_anfitriao']} → {'PASSA' if g4['passa'] else '**FALHA**'}")
        if not g4["passa"]:
            L.append(f"  - {g4['interpretacao']}: "
                     f"`{'`, `'.join(g4['anfitrioes_suspeitos'])}`")
            L.append("  - **é o alarme mais importante deste relatório**: sem rótulos, "
                     "é a única forma de saber que o detetor aprendeu o que não devia.")
    L.append(f"\n**Veredicto dos gates: "
             f"{'PASSA' if gates['veredicto'] else 'FALHA — não treinar sobre este corpus'}**")

    L.append("\n## Fase 4 — fila de rotulagem\n")
    if "erro" in stats_fila:
        L.append(f"- {stats_fila['erro']}")
    else:
        L.append(f"- janelas operacionais: {stats_fila['janelas_operacionais']}")
        L.append(f"- comportamentos distintos: {stats_fila['grupos_distintos']}")
        L.append(f"- **investigações a pedir ao RCA: {stats_fila['investigacoes']}** "
                 f"({', '.join(f'{k}={v}' for k, v in sorted(stats_fila['por_estrato'].items()))})")
        L.append(f"- janelas cobertas por propagação do rótulo: "
                 f"{stats_fila['janelas_cobertas_por_propagacao']}")
        L.append(f"- **{stats_fila['horas_rca_estimadas']} h de GPU** em vez de "
                 f"{stats_fila['horas_rca_sem_deduplicacao']} h sem deduplicação "
                 f"(poupança {stats_fila['fator_poupanca']}×)")

    if alarmes:
        L.append("\n## Alarmes\n")
        for a in alarmes:
            L.append(f"- {a}")

    L.append("\n## Próximo passo (não automatizado de propósito)\n")
    L.append("1. Parar o daemon (a GPU tem de estar livre — ver as armadilhas no README).")
    L.append("2. Correr o RCA sobre `fila/fila_rotulagem.csv` pela ordem de prioridade.")
    L.append("3. Aceitar como rótulo apenas os veredictos com `es_id` citado e "
             "assinatura dura confirmada por pivot.")
    L.append("4. Propagar o rótulo do representante às janelas do mesmo grupo.")
    L.append("5. Treinar o LoRA e correr os gates finais (fases 6–8 de "
             "`migracao/README.md`).")

    Path(caminho).write_text("\n".join(L), encoding="utf-8")


def main():
    consola_utf8()
    ap = argparse.ArgumentParser(description="Adaptação do Focuspa a uma empresa nova")
    ap.add_argument("--logs", required=True, help="pasta com os logs em bruto")
    ap.add_argument("--saida", default="saida_migracao", help="pasta de saída")
    ap.add_argument("--fracao-limpa", type=float, default=0.6, dest="fracao_limpa",
                    help="fração inicial do histórico de cada máquina tida por limpa")
    ap.add_argument("--percentil", type=int, default=90,
                    help="percentil do período limpo que fixa o limiar")
    ap.add_argument("--controlo", type=int, default=300,
                    help="janelas abaixo do limiar a incluir para estimar falsos negativos")
    ap.add_argument("--sem-paridade", action="store_true", dest="sem_paridade",
                    help="salta a verificação de paridade do janelamento (mais rápido)")
    ap.add_argument("--canal", default="sysmon",
                    help="filtro de canal (exportações reais misturam Sysmon, Security e "
                         "PowerShell, e os EventID colidem). '' desliga o filtro")
    ap.add_argument("--max-eventos", type=int, default=0, dest="max_eventos",
                    help="teto de eventos a ler (0 = todos)")
    args = ap.parse_args()

    t0 = time.time()
    p = pastas_saida(args.saida)
    print(f"\nlogs de entrada : {Path(args.logs).resolve()}")
    print(f"saída           : {p['base'].resolve()}")

    barra("FASE 0 — INGESTÃO")
    df, meta = fase_ingestao.ingerir(args.logs, p["janelas"],
                                     verificar_paridade=not args.sem_paridade,
                                     canal=args.canal, max_eventos=args.max_eventos)
    escrever_json(p["janelas"] / "ingestao.json", meta)

    barra("FASE 1 — PERÍODO DE RECOLHA LIMPA")
    df, perfis, alarmes, rotina = fase_perfil.dividir_e_perfilar(df, p["perfis"],
                                                                 args.fracao_limpa)

    barra("FASE 2 — DETETORES DE UMA CLASSE (um por anfitrião)")
    df, detetores, resumo_det = ajustar_todos(df, perfis, p["detetores"], args.percentil)
    df.to_csv(p["janelas"] / "janelas_pontuadas.csv", index=False)
    escrever_json(p["detetores"] / "resumo.json", resumo_det)

    barra("FASE 3 — GATES")
    gates = fase_gates.correr(df, resumo_det)
    escrever_json(p["base"] / "gates.json", gates)

    barra("FASE 4 — FILA DE ROTULAGEM")
    fila, stats = fase_fila.construir(df, detetores, rotina, args.controlo)
    if len(fila):
        fila.to_csv(p["fila"] / "fila_rotulagem.csv", index=False)
    escrever_json(p["fila"] / "estatisticas.json", stats)

    destino = p["relatorios"] / "relatorio.md"
    relatorio(destino, meta, perfis, resumo_det, gates, stats, alarmes, time.time() - t0)

    barra("CONCLUÍDO")
    print(f"   relatório : {destino}")
    print(f"   fila      : {p['fila'] / 'fila_rotulagem.csv'}")
    print(f"   gates     : {'PASSA' if gates['veredicto'] else 'FALHA'}")
    print(f"   tempo     : {time.time()-t0:.0f} s")


if __name__ == "__main__":
    main()
