"""
analisar_rca_debug.py
=====================
Analisador do flight recorder do RCA (logs/rca_debug/*.jsonl).

Cada investigação do daemon grava um registo completo: a janela que o modelo
viu (prompt), as pesquisas MCP que fez (trace), a resposta bruta, o veredicto
(attack_detected/severidade/causa-raiz) e a verdade (label_real). Este script
transforma isso em diagnóstico acionável para melhorar a geração do RCA.

Uso:
    python analisar_rca_debug.py                     # sumário + lista de erros
    python analisar_rca_debug.py --erros 20          # mostrar até 20 erros de cada tipo
    python analisar_rca_debug.py --window <id>       # dump completo de UMA investigação
    python analisar_rca_debug.py --csv saida.csv     # exportar tabela plana p/ Excel
    python analisar_rca_debug.py ficheiro.jsonl ...  # analisar ficheiros específicos
"""

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
PASTA_DEBUG = PROJECT_ROOT / "logs" / "rca_debug"


# ---------------------------------------------------------------------------
# Carregamento
# ---------------------------------------------------------------------------

def carregar(ficheiros: list[str]) -> list[dict]:
    caminhos = [Path(f) for f in ficheiros] if ficheiros else sorted(PASTA_DEBUG.glob("rca_*.jsonl"))
    if not caminhos:
        print(f"[ERRO] Sem ficheiros de debug em {PASTA_DEBUG}. Corre o daemon primeiro.")
        sys.exit(1)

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
                    registos.append(json.loads(linha))
                except json.JSONDecodeError:
                    print(f"[AVISO] {c.name}:{n} — linha JSONL inválida, ignorada.")
    print(f"[*] {len(registos)} investigações carregadas de {len(caminhos)} ficheiro(s).\n")
    return registos


# ---------------------------------------------------------------------------
# Métricas derivadas por registo
# ---------------------------------------------------------------------------

def _tools_do_trace(r: dict) -> list[dict]:
    return [e for e in (r.get("trace_mcp") or []) if e.get("evento") == "tool"]


def _pivots_vazios(r: dict) -> int:
    return sum(1 for t in _tools_do_trace(r) if t.get("vazio"))


def _resumo_registo(r: dict) -> str:
    tools = _tools_do_trace(r)
    vazios = _pivots_vazios(r)
    return (
        f"  • {r.get('window_id')} [{r.get('timestamp')}]\n"
        f"    label_real={r.get('label_real')} | attack_detected={r.get('attack_detected')} | "
        f"sev={r.get('severidade')} | causa_raiz={r.get('tem_causa_raiz')} | policy={r.get('violacao_policy')}\n"
        f"    pivots={len(tools)} (vazios: {vazios}) | dur={r.get('duracao_s')}s | ok={r.get('investigacao_ok')}\n"
        f"    título: {r.get('titulo')}\n"
        f"    resumo: {str(r.get('short_description'))[:180]}"
    )


# ---------------------------------------------------------------------------
# Relatório global
# ---------------------------------------------------------------------------

def sumario(registos: list[dict], max_erros: int) -> None:
    total = len(registos)
    por_categoria = Counter(r.get("veredicto_auditor") or "sem_label" for r in registos)
    com_ad = sum(1 for r in registos if r.get("attack_detected") is not None)
    incoerentes = [
        r for r in registos
        if r.get("attack_detected") is False
        and (r.get("tem_causa_raiz") or str(r.get("severidade")).lower() in ("medium", "high", "critical"))
    ]
    falhadas = [r for r in registos if not r.get("investigacao_ok", True)]
    sem_pivots = [r for r in registos if not _tools_do_trace(r)]
    todos_vazios = [
        r for r in registos
        if _tools_do_trace(r) and _pivots_vazios(r) == len(_tools_do_trace(r))
    ]
    duracoes = [float(r.get("duracao_s") or 0) for r in registos]

    print("=" * 72)
    print(" DIAGNÓSTICO DO RCA — flight recorder")
    print("=" * 72)
    print(f" Investigações: {total} | duração média: {sum(duracoes)/max(len(duracoes),1):.1f}s")
    print(f" Veredictos vs verdade: "
          + " | ".join(f"{k}: {v}" for k, v in sorted(por_categoria.items())))
    vp = por_categoria.get("rca_vp", 0); fn = por_categoria.get("rca_fn", 0)
    vn = por_categoria.get("rca_vn", 0); fp = por_categoria.get("rca_fp", 0)
    if vp + fp:
        print(f" Precisão do RCA: {vp/(vp+fp)*100:.2f}%", end="")
    if vp + fn:
        print(f" | Recall do RCA (sobre investigadas): {vp/(vp+fn)*100:.2f}%", end="")
    print()
    print("-" * 72)
    print(" SAÚDE DA GERAÇÃO:")
    print(f"   attack_detected presente no JSON: {com_ad}/{total} "
          f"({'OK' if com_ad == total else 'FALTA EM ' + str(total - com_ad) + ' — modelo não segue o schema'})")
    print(f"   Relatórios incoerentes (ad=false com sinais de ataque): {len(incoerentes)}")
    print(f"   Investigações com fallback/erro: {len(falhadas)}")
    print(f"   Sem NENHUM pivot MCP executado: {len(sem_pivots)}")
    print(f"   Com TODOS os pivots vazios (ES sem resultados): {len(todos_vazios)}"
          + ("  ← rever filtros/índice!" if todos_vazios else ""))

    # A parte que mais facilita melhorar a geração: LER os erros
    erros_fn = [r for r in registos if r.get("veredicto_auditor") == "rca_fn"]
    erros_fp = [r for r in registos if r.get("veredicto_auditor") == "rca_fp"]

    if erros_fn:
        print("\n" + "=" * 72)
        print(f" ☠️  ATAQUES REAIS DESCARTADOS PELO RCA ({len(erros_fn)}) — os casos a estudar:")
        print("=" * 72)
        for r in erros_fn[:max_erros]:
            print(_resumo_registo(r)); print()
    if erros_fp:
        print("=" * 72)
        print(f" ⚠️  FALSOS ALARMES CONFIRMADOS PELO RCA ({len(erros_fp)}):")
        print("=" * 72)
        for r in erros_fp[:max_erros]:
            print(_resumo_registo(r)); print()
    if incoerentes:
        print("=" * 72)
        print(f" 🔀 INCOERENTES ({len(incoerentes)}) — attack_detected contradiz o resto do JSON:")
        print("=" * 72)
        for r in incoerentes[:max_erros]:
            print(_resumo_registo(r)); print()

    print("Para veres UMA investigação completa (janela + pesquisas + relatório):")
    print("  python analisar_rca_debug.py --window <window_id>")


# ---------------------------------------------------------------------------
# Dump completo de uma investigação
# ---------------------------------------------------------------------------

def dump_window(registos: list[dict], window_id: str) -> None:
    alvo = [r for r in registos if str(r.get("window_id")) == window_id]
    if not alvo:
        print(f"[ERRO] window_id '{window_id}' não encontrado.")
        sys.exit(1)
    for r in alvo:
        print("=" * 72)
        print(f" INVESTIGAÇÃO {r.get('window_id')}  [{r.get('timestamp')}]  modelo={r.get('model')}")
        print("=" * 72)
        print(f" VERDADE: label_real={r.get('label_real')} | VEREDICTO: {r.get('veredicto_auditor')} "
              f"(confirma={r.get('rca_confirma')})")
        print(f" attack_detected={r.get('attack_detected')} | sev={r.get('severidade')} | "
              f"causa_raiz={r.get('tem_causa_raiz')} ({r.get('root_cause_es_id')}) | "
              f"policy={r.get('violacao_policy')}")
        print("\n--- O QUE O MODELO VIU (prompt/janela) " + "-" * 30)
        print(r.get("prompt") or "(prompt não gravado)")
        print("\n--- PESQUISAS MCP (trace) " + "-" * 42)
        for e in r.get("trace_mcp") or []:
            if e.get("evento") == "tool":
                print(f"  → {e.get('nome')}({json.dumps(e.get('args'), ensure_ascii=False)})")
                print(f"  ← {'(VAZIO) ' if e.get('vazio') else ''}{str(e.get('resultado'))[:600]}")
            else:
                print(f"  [{e.get('evento')}] " + json.dumps(
                    {k: v for k, v in e.items() if k != 'evento'}, ensure_ascii=False))
        print("\n--- RESPOSTA BRUTA DO MODELO " + "-" * 39)
        print(r.get("resposta_bruta") or "(vazia)")
        print("\n--- RELATÓRIO FINAL (pós-processado) " + "-" * 31)
        print(r.get("relatorio_final") or "(vazio)")
        print("=" * 72)


# ---------------------------------------------------------------------------
# Export CSV (para Excel / análise na tese)
# ---------------------------------------------------------------------------

CAMPOS_CSV = [
    "timestamp", "window_id", "model", "label_real", "veredicto_auditor",
    "rca_confirma", "attack_detected", "severidade", "tem_causa_raiz",
    "violacao_policy", "root_cause_es_id", "titulo", "short_description",
    "duracao_s", "n_logs_janela", "n_pivots", "pivots_vazios", "investigacao_ok",
]


def exportar_csv(registos: list[dict], caminho: str) -> None:
    with open(caminho, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=CAMPOS_CSV)
        w.writeheader()
        for r in registos:
            linha = {k: r.get(k, "") for k in CAMPOS_CSV}
            linha["n_pivots"] = len(_tools_do_trace(r))
            linha["pivots_vazios"] = _pivots_vazios(r)
            w.writerow(linha)
    print(f"[✓] CSV exportado: {caminho} ({len(registos)} linhas)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Analisador do flight recorder do RCA")
    ap.add_argument("ficheiros", nargs="*", help="JSONL específicos (default: logs/rca_debug/*.jsonl)")
    ap.add_argument("--window", help="dump completo de uma investigação pelo window_id")
    ap.add_argument("--erros", type=int, default=10, help="máx. de erros a listar por tipo (default 10)")
    ap.add_argument("--csv", help="exportar tabela plana para CSV")
    args = ap.parse_args()

    regs = carregar(args.ficheiros)
    if args.window:
        dump_window(regs, args.window)
    else:
        sumario(regs, args.erros)
    if args.csv:
        exportar_csv(regs, args.csv)
