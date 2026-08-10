"""
analisar_qualidade_rca.py
=========================
Auditoria OFFLINE da qualidade dos relatórios do RCA (flight recorder).

Complementa o analisar_rca_debug.py: enquanto esse avalia a DECISÃO
(veredicto vs label), este avalia a FUNDAMENTAÇÃO — se o texto do relatório
está ancorado na evidência real, é internamente coerente e cumpre o processo.
Todas as métricas são determinísticas (sem LLM juiz), calculadas apenas a
partir do que o modelo viu (prompt) e escreveu (relatório), pelo que
funcionam igualmente em produção real, onde não existem labels.

Métricas por relatório:
  1. ANCORAGEM      — todas as referências #n do relatório existem na janela?
                      (referência inventada = alucinação de evidência)
  2. COERÊNCIA      — attack_detected ⇔ causa-raiz; severidade compatível
                      com o veredicto (regras estritas do prompt SOC).
  3. CORRELAÇÃO     — quando houve pesquisa ES (pivot), o relatório cita-a?
  4. CHECKLIST      — sinais duros presentes na janela (mstsc, EventID 8,
                      eventvwr, wevtutil, lsass) são mencionados no texto?
  5. TTPs MITRE     — técnicas citadas têm formato válido (Txxxx[.yyy])?
  6. IDIOMA/FORMATO — título em PT-PT; relatório com tamanho útil.

Uso:
    python analisar_qualidade_rca.py                          # tudo
    python analisar_qualidade_rca.py --desde "2026-07-11 00:40"
    python analisar_qualidade_rca.py --exemplos 5             # piores casos
    python analisar_qualidade_rca.py ficheiro.jsonl ...       # ficheiros específicos
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
PASTA_DEBUG = PROJECT_ROOT / "logs" / "rca_debug"
print(f"[*] Pasta de métricas: {PASTA_DEBUG}")
SEV_ATAQUE = {"medium", "high", "critical"}

# Sinais duros: (nome, presença no prompt, menção aceitável no relatório)
SINAIS_DUROS = [
    ("mstsc/RDP", re.compile(r"mstsc\.exe|Dest: [\d.]+:3389", re.I), re.compile(r"mstsc|\bRDP\b|remote desktop|T1021", re.I)),
    ("EventID 8", re.compile(r"EventID 8\b"), re.compile(r"EventID 8\b|CreateRemoteThread|inje", re.I)),
    ("eventvwr", re.compile(r"eventvwr", re.I), re.compile(r"eventvwr|UAC|T1548", re.I)),
    ("wevtutil", re.compile(r"wevtutil", re.I), re.compile(r"wevtutil|manifesto|canais de log|T1562", re.I)),
    ("lsass access", re.compile(r"lsass\.exe.{0,120}Access:", re.I | re.S), re.compile(r"lsass", re.I)),
]

RE_INDICE_PROMPT = re.compile(r"\[#(\d+)\]")
# No relatório final as referências válidas foram resolvidas para '#n [ID: ...]';
# um '#n' sem resolução ou fora da janela é suspeito. Ignora headers Markdown e TTPs.
RE_INDICE_RELATORIO = re.compile(r"#(\d+)\b")
RE_TTP = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
RE_TTP_MAL_FORMADO = re.compile(r"\bT\d{1,3}\b(?!\d)|\bT\d{5,}\b")
RE_CITA_CORRELACAO = re.compile(
    r"correla|pesquis|pivot|hora anterior|60 min|n[aã]o devolveu|sem resultados|"
    r"es_log|elasticsearch|per[ií]odo anterior|antes da janela|incidente ativo", re.I)
RE_PT = re.compile(r"[çãáéíóõâêà]|atividade|janela|leg[ií]tim|suspeit|rotineir", re.I)
RE_EN = re.compile(r"\b(the|and|was|were|detected|activity|system|maintenance|routine)\b", re.I)


def carregar(ficheiros: list[str], desde: str | None) -> list[dict]:
    caminhos: list[Path] = []
    if ficheiros:
        for f in ficheiros:
            p = Path(f)
            if not p.exists() and not p.is_absolute():
                for candidato in (PROJECT_ROOT / p, PASTA_DEBUG / p.name):
                    if candidato.exists():
                        p = candidato
                        break
            caminhos.append(p)
    else:
        caminhos = sorted(PASTA_DEBUG.glob("rca_*.jsonl"))
    print(f"[*] Carregando desde a rota {caminhos} ")
    registos = []
    for c in caminhos:
        if not c.exists():
            print(f"[AVISO] {c} não existe — ignorado.")
            continue
        with open(c, encoding="utf-8") as fh:
            for n, linha in enumerate(fh, 1):
                linha = linha.strip()
                if not linha:
                    continue
                try:
                    r = json.loads(linha)
                except json.JSONDecodeError:
                    print(f"[AVISO] {c.name}:{n} — linha inválida, ignorada.")
                    continue
                if desde and r.get("timestamp", "") < desde:
                    continue
                registos.append(r)
    return registos


def avaliar(r: dict) -> dict:
    """Avalia um relatório; devolve dict de resultados por métrica (True=ok)."""
    prompt = r.get("prompt") or ""
    rel = r.get("relatorio_final") or ""
    titulo = str(r.get("titulo") or "")
    ad = r.get("attack_detected")
    sev = str(r.get("severidade") or "").lower()
    causa = r.get("tem_causa_raiz")
    pivots = sum(
        1 for e in (r.get("trace_mcp") or [])
        if e.get("evento") == "tool" and e.get("nome") == "es_log_search_tool"
    )

    out = {"window_id": r.get("window_id"), "timestamp": r.get("timestamp")}

    # 1. ANCORAGEM — referências #n do relatório têm de existir na janela
    validos = {int(m) for m in RE_INDICE_PROMPT.findall(prompt)}
    refs = [int(m) for m in RE_INDICE_RELATORIO.findall(rel)]
    refs_invalidas = [n for n in refs if n not in validos]
    out["tem_referencias"] = bool(refs)
    out["ancorado"] = bool(refs) and not refs_invalidas
    out["refs_total"] = len(refs)
    out["refs_invalidas"] = len(refs_invalidas)

    # 2. COERÊNCIA — regras estritas do prompt SOC
    incoerencias = []
    if ad is True and causa is False:
        incoerencias.append("attack=true sem causa-raiz")
    if ad is False and causa is True:
        incoerencias.append("attack=false com causa-raiz")
    if ad is False and sev in SEV_ATAQUE:
        incoerencias.append(f"attack=false com severidade {sev}")
    if ad is None:
        incoerencias.append("attack_detected em falta")
    out["coerente"] = not incoerencias
    out["incoerencias"] = incoerencias

    # 3. CORRELAÇÃO — pivot executado deve deixar rasto no texto
    out["pivots"] = pivots
    out["cita_correlacao"] = bool(RE_CITA_CORRELACAO.search(rel)) if pivots else None

    # 4. CHECKLIST — sinais duros da janela mencionados no relatório
    #
    # Procurar só no BLOCO DE EVENTOS (a partir do primeiro '[#1]'), nunca no
    # prompt inteiro: as instruções do prompt SOC dão exemplos literais de
    # técnicas ("ex.: wevtutil clear-log"), e procurá-los no texto todo faz o
    # sinal aparecer em 100% das janelas. Medido em 2026-07-24: 'wevtutil' casava
    # em 589/589 prompts mas só em 75 blocos de eventos reais — o resultado era
    # exigir ao relatório que falasse de algo que não estava na janela, e a
    # cobertura do checklist afundava de forma artificial (14,5% vs 75,1% reais).
    # Os outros 4 sinais não são afetados (casam sempre dentro dos eventos).
    # Delimitar dos DOIS lados: há instruções antes ('ex.: wevtutil clear-log')
    # e depois ('Comportamento malicioso claro (mimikatz, ...)') da lista.
    _ini = prompt.find("[#1]")
    _marcas = list(RE_INDICE_PROMPT.finditer(prompt))
    if _ini >= 0 and _marcas:
        _fim = prompt.find("\n\n", _marcas[-1].start())
        eventos = prompt[_ini:_fim if _fim > 0 else len(prompt)]
    else:
        eventos = prompt
    presentes, cobertos = [], []
    for nome, rx_prompt, rx_rel in SINAIS_DUROS:
        if rx_prompt.search(eventos):
            presentes.append(nome)
            if rx_rel.search(rel):
                cobertos.append(nome)
    out["sinais_presentes"] = presentes
    out["sinais_cobertos"] = cobertos
    out["checklist_ok"] = (set(presentes) == set(cobertos)) if presentes else None

    # 5. TTPs MITRE — formato válido (Txxxx ou Txxxx.yyy)
    #
    # DENOMINADOR: só faz sentido exigir TTPs a quem CONFIRMOU um ataque. Um
    # relatório que dispensa a janela como benigna não tem técnica nenhuma para
    # mapear, e citar uma seria até errado. Medir sobre o total dava 41,3% e
    # levava a crer que o modelo esquecia os TTPs em 6 de cada 10 casos; medido
    # sobre os confirmados dá 99,9% (924/925 no replay de 2026-07-10/11). O 41,3%
    # era artefacto do denominador, não uma falha do modelo.
    #
    # DOIS NÍVEIS, porque medem coisas diferentes e só um é sobre o relatório:
    #   - cita_ttp        : TTPs no RELATÓRIO PERSISTIDO (o que o analista lê);
    #   - ttp_no_modelo   : TTPs na RESPOSTA BRUTA do modelo (campo mitre_ttps do
    #                       JSON) — mede a conformidade do modelo, não do produto.
    # Medido em 2026-07-15/24 nos JSONL de 07-10/11: o modelo emite TTPs em
    # 924/925 (99,9%) dos confirmados, mas só 836/925 (90,4%) chegam ao relatório
    # renderizado. Os ~10% de diferença são perda no pós-processamento, não falha
    # do modelo — e reportar 99,9% numa tabela sobre a qualidade dos RELATÓRIOS
    # atribui ao produto final um mérito que é do output cru.
    ttps = RE_TTP.findall(rel + " " + titulo)
    mal = RE_TTP_MAL_FORMADO.findall(rel)
    out["cita_ttp"] = bool(ttps)
    out["ttp_no_modelo"] = bool(RE_TTP.search(r.get("resposta_bruta") or ""))
    out["ttps_ok"] = not mal
    out["confirma_ataque"] = (ad is True) if ad is not None else (sev in SEV_ATAQUE or causa is True)

    # 6. IDIOMA / FORMATO
    em_pt = bool(RE_PT.search(titulo)) or not RE_EN.search(titulo)
    out["titulo_pt"] = em_pt
    out["tamanho_util"] = len(rel) >= 300
    out["tamanho"] = len(rel)

    return out


def pct(num: int, den: int) -> str:
    return f"{100.0 * num / den:6.2f}%" if den else "   n/a"


def imprimir_sumario(avaliacoes: list[dict], n_exemplos: int) -> None:
    total = len(avaliacoes)
    if not total:
        print("[ERRO] Sem registos para avaliar.")
        return

    com_refs = [a for a in avaliacoes if a["tem_referencias"]]
    ancorados = [a for a in com_refs if a["ancorado"]]
    total_refs = sum(a["refs_total"] for a in avaliacoes)
    total_refs_inv = sum(a["refs_invalidas"] for a in avaliacoes)
    coerentes = [a for a in avaliacoes if a["coerente"]]
    com_pivot = [a for a in avaliacoes if a["cita_correlacao"] is not None]
    citam = [a for a in com_pivot if a["cita_correlacao"]]
    com_sinais = [a for a in avaliacoes if a["checklist_ok"] is not None]
    checklist = [a for a in com_sinais if a["checklist_ok"]]
    pt = [a for a in avaliacoes if a["titulo_pt"]]
    # TTPs: denominador = relatórios que confirmam ataque (ver avaliar()).
    confirmados = [a for a in avaliacoes if a["confirma_ataque"]]
    dispensados = [a for a in avaliacoes if not a["confirma_ataque"]]
    ttp_conf = [a for a in confirmados if a["cita_ttp"]]
    ttp_modelo = [a for a in confirmados if a["ttp_no_modelo"]]
    ttp_disp = [a for a in dispensados if a["cita_ttp"]]
    ttp_ok = [a for a in avaliacoes if a["ttps_ok"]]
    uteis = [a for a in avaliacoes if a["tamanho_util"]]

    print("=" * 72)
    print(" QUALIDADE DOS RELATÓRIOS RCA — auditoria determinística (sem juiz LLM)")
    print("=" * 72)
    print(f" Relatórios avaliados: {total}"
          f"  ({avaliacoes[0]['timestamp']} → {avaliacoes[-1]['timestamp']})")
    print()
    print(" 1. ANCORAGEM NA EVIDÊNCIA")
    print(f"    Relatórios que citam eventos #n:        {pct(len(com_refs), total)}  ({len(com_refs)}/{total})")
    print(f"    ... 100% ancorados (zero refs falsas):  {pct(len(ancorados), len(com_refs))}  ({len(ancorados)}/{len(com_refs)})")
    print(f"    Referências inventadas no total:        {total_refs_inv} de {total_refs} refs")
    print()
    print(" 2. COERÊNCIA INTERNA (veredicto ⇔ causa-raiz ⇔ severidade)")
    print(f"    Relatórios coerentes:                   {pct(len(coerentes), total)}  ({len(coerentes)}/{total})")
    print()
    print(" 3. CITAÇÃO DA CORRELAÇÃO (quando houve pesquisa ES)")
    print(f"    Relatórios que citam a pesquisa:        {pct(len(citam), len(com_pivot))}  ({len(citam)}/{len(com_pivot)})")
    print()
    print(" 4. CHECKLIST DE SINAIS DUROS (mstsc, EvID 8, eventvwr, wevtutil, lsass)")
    print(f"    Janelas com sinal duro:                 {len(com_sinais)}")
    print(f"    ... com TODOS os sinais avaliados:      {pct(len(checklist), len(com_sinais))}  ({len(checklist)}/{len(com_sinais)})")
    cnt_p, cnt_c = Counter(), Counter()
    for a in com_sinais:
        cnt_p.update(a["sinais_presentes"])
        cnt_c.update(a["sinais_cobertos"])
    for nome in cnt_p:
        print(f"      · {nome:<12} mencionado em {cnt_c[nome]}/{cnt_p[nome]} ({100.0*cnt_c[nome]/cnt_p[nome]:.0f}%)")
    print()
    print(" 5. TTPs MITRE   (denominador = relatórios que CONFIRMAM ataque)")
    print(f"    No RELATÓRIO (o que o analista lê):     {pct(len(ttp_conf), len(confirmados))}"
          f"  ({len(ttp_conf)}/{len(confirmados)})   <- qualidade do produto")
    print(f"    Na resposta bruta do modelo:            {pct(len(ttp_modelo), len(confirmados))}"
          f"  ({len(ttp_modelo)}/{len(confirmados)})   <- conformidade do modelo")
    _perda = len(ttp_modelo) - len(ttp_conf)
    if _perda > 0:
        print(f"      → {_perda} relatórios perdem os TTPs no pós-processamento "
              f"({100.0*_perda/len(confirmados):.1f}% dos confirmados)")
    print(f"    ... sem TTPs mal formados:              {pct(len(ttp_ok), total)}  ({len(ttp_ok)}/{total})")
    print(f"    Dispensados que mencionam TTPs:         {pct(len(ttp_disp), len(dispensados))}"
          f"  ({len(ttp_disp)}/{len(dispensados)})")
    print("      (menções contextuais em janelas benignas; não são exigidas nem são erro)")
    print()
    print(" 6. IDIOMA E FORMATO")
    print(f"    Título em PT-PT:                        {pct(len(pt), total)}  ({len(pt)}/{total})")
    print(f"    Relatório com tamanho útil (≥300 ch.):  {pct(len(uteis), total)}  ({len(uteis)}/{total})")
    print()

    # Score composto: média das 5 taxas principais (ancoragem, coerência,
    # correlação, checklist, idioma) — cada uma no seu denominador aplicável.
    taxas = []
    if com_refs: taxas.append(len(ancorados) / len(com_refs))
    if total: taxas.append(len(coerentes) / total)
    if com_pivot: taxas.append(len(citam) / len(com_pivot))
    if com_sinais: taxas.append(len(checklist) / len(com_sinais))
    if total: taxas.append(len(pt) / total)
    if taxas:
        print("-" * 72)
        print(f" SCORE COMPOSTO DE QUALIDADE: {100.0 * sum(taxas) / len(taxas):.2f}%"
              f"   (média de {len(taxas)} dimensões)")
    print("=" * 72)

    if n_exemplos:
        problemas = [a for a in avaliacoes if a["refs_invalidas"] or not a["coerente"]
                     or a["cita_correlacao"] is False or a["checklist_ok"] is False]
        if problemas:
            print(f"\n PIORES CASOS ({min(n_exemplos, len(problemas))} de {len(problemas)} com falhas):")
            problemas.sort(key=lambda a: (a["refs_invalidas"], not a["coerente"]), reverse=True)
            for a in problemas[:n_exemplos]:
                falhas = []
                if a["refs_invalidas"]: falhas.append(f"{a['refs_invalidas']} ref(s) inventada(s)")
                if not a["coerente"]: falhas.append("; ".join(a["incoerencias"]))
                if a["cita_correlacao"] is False: falhas.append("pivot não citado")
                if a["checklist_ok"] is False:
                    em_falta = set(a["sinais_presentes"]) - set(a["sinais_cobertos"])
                    falhas.append(f"sinais não avaliados: {', '.join(sorted(em_falta))}")
                print(f"   [{a['timestamp']}] {a['window_id']}")
                print(f"      → {' | '.join(falhas)}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Auditoria de qualidade dos relatórios RCA.")
    ap.add_argument("ficheiros", nargs="*", help="JSONL específicos (default: logs/rca_debug/*.jsonl)")
    ap.add_argument("--desde", default=None, help="só registos com timestamp >= este (ex.: '2026-07-11 00:40')")
    ap.add_argument("--exemplos", type=int, default=5, help="nº de piores casos a listar (0 = nenhum)")
    args = ap.parse_args()

    registos = carregar(args.ficheiros, args.desde)
    print(f"[*] {len(registos)} investigações carregadas.\n")
    avaliacoes = [avaliar(r) for r in registos]
    imprimir_sumario(avaliacoes, args.exemplos)


if __name__ == "__main__":
    main()
