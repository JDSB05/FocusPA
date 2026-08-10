"""
auditar_fp_rca.py
=================
Auditoria dos FALSOS POSITIVOS do RCA contra a evidência real no Elasticsearch.

PORQUE ESTE SCRIPT EXISTE
-------------------------
O auditor conta como "FP" toda a janela com Label 0 que o RCA confirmou como
ataque. Mas as labels do LMD-2023 não são fiáveis nos extremos (decisão 6 do
CLAUDE.md): há ataques reais rotulados com Label 0 — mimikatz, executáveis a
ligar para a porta 4444, PSTools. Se um "FP" cita como causa-raiz um evento que
EXISTE no Elasticsearch e traz uma assinatura dura de ataque, o erro está na
label, não no RCA.

Sem esta auditoria, a precisão reportada do RCA é um PISO, não o valor real.
Na sessão de 2026-07-24 os 37 FP eram todos "injeção de código" e "movimento
lateral via RDP" — exatamente as assinaturas que a decisão 6 identifica como
mal rotuladas. Este script decide caso a caso, com a evidência à frente, em vez
de assumir.

COMO DECIDE (determinístico, sem LLM juiz)
------------------------------------------
Para cada FP:
  1. vai buscar ao ES o evento citado como causa-raiz (root_cause_es_id);
  2. procura ASSINATURAS DURAS nesse evento e nos eventos da janela (o prompt
     guardado no flight recorder), não no texto do relatório — o que o modelo
     escreveu não pode servir para se validar a si próprio;
  3. classifica:
       MAL ROTULADO   — causa-raiz existe no ES E tem assinatura dura de ataque
       FP GENUINO     — nenhuma assinatura dura: o RCA confirmou sem base forte
       NAO VERIFICAVEL— sem es_id, ou id inexistente no ES (inclui janelas 'win_*'
                        sem documento individual, e IDs alucinados)

Uso:
    python scripts/auditoria/auditar_fp_rca.py
    python scripts/auditoria/auditar_fp_rca.py --desde "2026-07-24 10:40"
    python scripts/auditoria/auditar_fp_rca.py --exemplos 10
    python scripts/auditoria/auditar_fp_rca.py --sem-es      # só o prompt, não consulta o ES
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
PASTA_DEBUG = PROJECT_ROOT / "logs" / "rca_debug"

# Assinaturas duras: padrões que, sozinhos, justificam tratar a janela como
# ataque independentemente da label. Cada uma tem a técnica MITRE associada
# para o relatório final. Deliberadamente CONSERVADORAS -- preferimos
# classificar como "FP genuino" do que inflacionar a precisão do RCA.
ASSINATURAS = [
    ("mimikatz",        re.compile(r"mimikatz|sekurlsa|gentilkiwi", re.I),                    "T1003 dump de credenciais"),
    ("lsass dump",      re.compile(r"lsass\.exe.{0,160}(?:Access:\s*0x1010|0x1410|GrantedAccess)", re.I | re.S), "T1003.001 acesso a LSASS"),
    ("porta 4444",      re.compile(r"Dest(?:ination)?[^\n]{0,40}:4444\b", re.I),              "T1571 canal C2 em porta suspeita"),
    ("PSTools/PsExec",  re.compile(r"psexec|psexesvc|PSEXESVC\.exe", re.I),                   "T1569.002 execução remota"),
    ("CreateRemoteThread", re.compile(r"EventID 8\b|CreateRemoteThread", re.I),               "T1055 injeção de código"),
    ("wevtutil clear",  re.compile(r"wevtutil\s+(?:cl|clear-log)", re.I),                     "T1070.001 limpeza de logs"),
    ("eventvwr bypass", re.compile(r"eventvwr\.exe", re.I),                                   "T1548.002 bypass de UAC"),
    ("mstsc/RDP",       re.compile(r"mstsc\.exe|Dest[^\n]{0,40}:3389\b", re.I),               "T1021.001 movimento lateral RDP"),
    ("procdump lsass",  re.compile(r"procdump.{0,60}lsass", re.I | re.S),                     "T1003.001 dump de LSASS"),
    ("encoded powershell", re.compile(r"powershell[^\n]{0,80}(?:-enc\b|-EncodedCommand)", re.I), "T1059.001 comando ofuscado"),
]


def carregar(ficheiros: list[str], desde: str | None) -> list[dict]:
    alvos = [Path(f) for f in ficheiros] if ficheiros else sorted(PASTA_DEBUG.glob("*.jsonl"))
    registos = []
    for caminho in alvos:
        if not caminho.exists():
            print(f"[AVISO] {caminho} não existe — ignorado.")
            continue
        with open(caminho, encoding="utf-8", errors="replace") as fh:
            for linha in fh:
                linha = linha.strip()
                if not linha:
                    continue
                try:
                    r = json.loads(linha)
                except json.JSONDecodeError:
                    continue
                if desde and r.get("timestamp", "") < desde:
                    continue
                registos.append(r)
    return registos


RE_INDICE = re.compile(r"\[#\d+\]")


def bloco_eventos(prompt: str) -> str:
    """Só a lista de eventos da janela, delimitada dos DOIS lados.

    As instruções do prompt SOC citam técnicas por nome como exemplo, e não só
    antes da lista de eventos: o texto a seguir contém 'Comportamento malicioso
    claro (mimikatz, ransomware, shells) → severity...'. Cortar apenas no
    primeiro '[#1]' deixa esse rodapé lá dentro e faz TODAS as janelas parecerem
    conter mimikatz — 589/589 na sessão de 2026-07-24, incluindo as 12 que o RCA
    dispensou como benignas. Daí delimitar até ao fim do último evento.
    """
    inicio = prompt.find("[#1]")
    if inicio < 0:
        return ""
    marcas = list(RE_INDICE.finditer(prompt))
    if not marcas:
        return ""
    fim = prompt.find("\n\n", marcas[-1].start())
    return prompt[inicio:fim if fim > 0 else len(prompt)]


def procurar_assinaturas(texto: str) -> list[tuple[str, str]]:
    return [(nome, ttp) for nome, rx, ttp in ASSINATURAS if rx.search(texto)]


def buscar_eventos_es(es_ids: list[str]) -> dict:
    """{es_id: doc} para os ids que existem no ES. Vazio se o ES não responder."""
    if not es_ids:
        return {}
    try:
        from app.services.elastic import get_logs_by_ids
    except Exception as e:
        print(f"[AVISO] não foi possível importar o cliente do Elasticsearch: {e}")
        return {}
    encontrados = {}
    lote = 200
    for i in range(0, len(es_ids), lote):
        try:
            docs = get_logs_by_ids(es_ids[i:i + lote]) or []
        except Exception as e:
            print(f"[AVISO] falha no mget ao Elasticsearch: {e}")
            return encontrados
        for doc in docs:
            if isinstance(doc, dict):
                _id = doc.get("_id") or doc.get("es_id")
                if _id:
                    encontrados[str(_id)] = doc
    return encontrados


def resultados_pivots(r: dict) -> str:
    """Eventos que o RCA trouxe do ES pelas pesquisas de correlação.

    Evidência legítima e verificável: são documentos do Elasticsearch devolvidos
    pela ferramenta, não texto escrito pelo modelo. Ignorá-los seria injusto para
    o RCA — a maioria das confirmações de movimento lateral assenta em eventos
    fora da janela original, que é precisamente o que o guard de pivots força.
    """
    partes = []
    for e in (r.get("trace_mcp") or []):
        if e.get("evento") == "tool" and e.get("resultado"):
            partes.append(str(e["resultado"]))
    return "\n".join(partes)


def classificar(r: dict, docs_es: dict, usar_es: bool) -> dict:
    es_id = r.get("root_cause_es_id") or ""
    eventos = bloco_eventos(r.get("prompt") or "")
    pivots = resultados_pivots(r)

    doc = docs_es.get(str(es_id)) if es_id else None
    texto_causa = json.dumps(doc, ensure_ascii=False) if doc else ""

    sig_janela = procurar_assinaturas(eventos)
    sig_causa = procurar_assinaturas(texto_causa) if texto_causa else []
    sig_pivot = procurar_assinaturas(pivots) if pivots else []
    todas = {n: t for n, t in (sig_janela + sig_causa + sig_pivot)}

    causa_valida = bool(doc) if usar_es else bool(es_id)
    if todas:
        veredicto = "mal_rotulado"
    elif not causa_valida:
        veredicto = "nao_verificavel"
    else:
        veredicto = "fp_genuino"

    return {
        "window_id": r.get("window_id"),
        "timestamp": r.get("timestamp"),
        "titulo": r.get("titulo"),
        "severidade": r.get("severidade"),
        "es_id": es_id,
        "causa_no_es": bool(doc),
        "assinaturas": sorted(todas),
        "origem_evidencia": "|".join(sorted(set(
            ([" janela"] if sig_janela else []) + (["causa-raiz"] if sig_causa else [])
            + (["pivot ES"] if sig_pivot else [])
        ))).strip(),
        "ttps": sorted(set(todas.values())),
        "veredicto": veredicto,
    }


def controlo_negativo(registos: list[dict]) -> list[str]:
    """Valida o método: as assinaturas discriminam mesmo, ou marcam tudo?

    Se as janelas que o RCA DISPENSOU tivessem assinaturas duras na mesma
    proporção das que confirmou, o critério não valeria nada e a reclassificação
    dos FP seria wishful thinking. Esta tabela é impressa sempre, para que o
    resultado nunca seja lido sem o seu controlo.

    Medido em 2026-07-24: confirmadas 77-89% com assinatura, dispensadas 3-17%.
    A presença de evidência dura acompanha o VEREDICTO DO RCA, não a label —
    que é exatamente o argumento de que as labels são o elo fraco.
    """
    grupos = [
        ("FP  (Label 0, RCA confirma)", "rca_fp"),
        ("VN  (Label 0, RCA dispensa)", "rca_vn"),
        ("VP  (Label 1, RCA confirma)", "rca_vp"),
        ("FN  (Label 1, RCA dispensa)", "rca_fn"),
    ]
    linhas = ["-" * 76,
              " CONTROLO DO MÉTODO — as assinaturas discriminam ou marcam tudo?",
              "-" * 76,
              f"   {'grupo':<28}{'n':>6}{'com assinatura':>16}{'taxa':>8}"]
    for nome, cat in grupos:
        g = [r for r in registos if r.get("veredicto_auditor") == cat]
        if not g:
            continue
        k = sum(1 for r in g
                if procurar_assinaturas(bloco_eventos(r.get("prompt") or "")
                                        + "\n" + resultados_pivots(r)))
        linhas.append(f"   {nome:<28}{len(g):>6}{k:>16}{k * 100.0 / len(g):7.1f}%")
    linhas += [
        "",
        "   Se as taxas de 'confirma' e 'dispensa' fossem parecidas, o critério não",
        "   discriminaria e a reclassificação acima não seria de confiar.",
        "",
    ]
    return linhas


def imprimir(res: list[dict], total_rca: int, n_exemplos: int, usar_es: bool,
             registos: list[dict] | None = None) -> None:
    sep = "=" * 76
    print(sep)
    print(" AUDITORIA DOS FALSOS POSITIVOS DO RCA — evidência vs label do LMD")
    print(sep)
    if not res:
        print(" Nenhum FP do RCA no período — nada a auditar.")
        print(sep)
        return

    c = Counter(x["veredicto"] for x in res)
    mal, gen, nv = c["mal_rotulado"], c["fp_genuino"], c["nao_verificavel"]
    n = len(res)
    print(f" FPs auditados: {n}"
          + (f"   (de {total_rca} investigações no período)" if total_rca else ""))
    print(f" Fonte da evidência: {'Elasticsearch + janela do prompt' if usar_es else 'apenas janela do prompt (--sem-es)'}")
    print()
    print(f"   MAL ROTULADOS  {mal:4d}  ({100.0*mal/n:5.1f}%)  ataque real com Label 0 — erro da label, não do RCA")
    print(f"   FP GENUINOS    {gen:4d}  ({100.0*gen/n:5.1f}%)  sem assinatura dura — o RCA confirmou sem base forte")
    print(f"   NAO VERIFICAV. {nv:4d}  ({100.0*nv/n:5.1f}%)  sem causa-raiz utilizável no ES")
    print()

    if mal:
        cnt = Counter(a for x in res if x["veredicto"] == "mal_rotulado" for a in x["assinaturas"])
        print(" Assinaturas duras encontradas nos mal rotulados:")
        for nome, k in cnt.most_common():
            ttp = next((t for n_, _, t in ASSINATURAS if n_ == nome), "")
            print(f"   {k:4d}x  {nome:<20} {ttp}")
        print()

    if registos:
        print("\n".join(controlo_negativo(registos)))

    # A leitura que interessa para a tese: a precisão reportada é um piso.
    print("-" * 76)
    print(" IMPACTO NA PRECISÃO REPORTADA DO RCA")
    print("-" * 76)
    print(f"   O auditor conta os {n} como falsos positivos.")
    if mal:
        print(f"   Destes, {mal} têm evidência dura de ataque: contá-los como erro do RCA")
        print("   subestima a precisão. A precisão real está entre o valor reportado")
        print(f"   (todos os {n} contam como FP) e o valor com os {mal} reclassificados.")
    if gen:
        print(f"   Os {gen} FP genuínos são os que valem análise qualitativa — são casos em")
        print("   que o RCA confirmou ataque sem assinatura dura na janela nem na causa-raiz.")
    print()

    if n_exemplos:
        for rotulo, chave in (("MAL ROTULADOS", "mal_rotulado"), ("FP GENUINOS", "fp_genuino")):
            amostra = [x for x in res if x["veredicto"] == chave][:n_exemplos]
            if not amostra:
                continue
            print("-" * 76)
            print(f" EXEMPLOS — {rotulo} ({min(n_exemplos, len(amostra))} de {c[chave]})")
            print("-" * 76)
            for x in amostra:
                print(f"   [{x['timestamp']}] {x['window_id']}")
                print(f"      {str(x['severidade']).upper():<9} {str(x['titulo'])[:64]}")
                print(f"      causa-raiz: {x['es_id'] or '(sem es_id)'}"
                      f"{'  [confirmada no ES]' if x['causa_no_es'] else '  [não encontrada no ES]'}")
                if x["assinaturas"]:
                    print(f"      assinaturas: {', '.join(x['assinaturas'])}"
                          f"   (em: {x['origem_evidencia']})")
                print()
    print(sep)


def main() -> None:
    ap = argparse.ArgumentParser(description="Audita os FP do RCA contra a evidência real.")
    ap.add_argument("ficheiros", nargs="*", help="JSONL específicos (default: logs/rca_debug/*.jsonl)")
    ap.add_argument("--desde", default=None, help="só registos com timestamp >= este")
    ap.add_argument("--exemplos", type=int, default=5, help="nº de exemplos por categoria (0 = nenhum)")
    ap.add_argument("--sem-es", action="store_true", dest="sem_es",
                    help="não consultar o Elasticsearch (usa só a janela do prompt)")
    ap.add_argument("--csv", default=None, help="grava o detalhe por FP neste CSV")
    args = ap.parse_args()

    registos = carregar(args.ficheiros, args.desde)
    print(f"[*] {len(registos)} investigações carregadas.")
    fps = [r for r in registos if r.get("veredicto_auditor") == "rca_fp"]
    print(f"[*] {len(fps)} falsos positivos do RCA a auditar.")
    if not fps:
        imprimir([], len(registos), 0, not args.sem_es)
        return

    docs = {}
    if not args.sem_es:
        ids = [str(r["root_cause_es_id"]) for r in fps if r.get("root_cause_es_id")]
        print(f"[*] a consultar o Elasticsearch por {len(ids)} causas-raiz...")
        docs = buscar_eventos_es(ids)
        print(f"[*] {len(docs)} encontradas no índice.")

    res = [classificar(r, docs, not args.sem_es) for r in fps]
    imprimir(res, len(registos), args.exemplos, not args.sem_es, registos)

    if args.csv:
        import csv
        with open(args.csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(res[0].keys()))
            w.writeheader()
            for x in res:
                w.writerow({**x, "assinaturas": "|".join(x["assinaturas"]), "ttps": "|".join(x["ttps"])})
        print(f"[*] detalhe gravado em {args.csv}")


if __name__ == "__main__":
    main()
