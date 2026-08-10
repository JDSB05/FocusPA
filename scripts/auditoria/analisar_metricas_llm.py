# -*- coding: utf-8 -*-
"""
Auditoria das métricas de LLM (tarefa 5 de 18/07/2026).

1) Resume o logs/llm_metrics.csv por modelo/operação (chamadas, duração,
   tokens/s) e identifica a fonte dos tokens (estimativa vs contadores reais).
2) Resume os tempos e contadores por ronda do flight recorder do RCA
   (logs/rca_debug/*.jsonl) — os contadores reais (eval_count, tokens/s)
   só existem em registos gravados após a correção de 2026-07-18.
3) VERIFICAÇÃO EMPÍRICA: faz uma chamada real ao Ollama e compara a estimativa
   tiktoken (cl100k_base, método antigo) com os contadores reais do Ollama
   (tokenizador do modelo, método novo) — quantifica o erro da métrica antiga.

Uso: python scripts/auditoria/analisar_metricas_llm.py [--sem-live] [--modelo qwen2.5:1.5b]
"""
import sys
sys.stdout.reconfigure(encoding="utf-8")

import csv
import json
import statistics as st
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
CSV_PATH = PROJECT_ROOT / "logs" / "llm_metrics.csv"
RCA_DIR = PROJECT_ROOT / "logs" / "rca_debug"


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def resumo_csv():
    print("=" * 74)
    print(" [1] logs/llm_metrics.csv — por modelo/operação")
    print("=" * 74)
    if not CSV_PATH.exists():
        print("(ficheiro não existe)")
        return
    grupos = defaultdict(list)
    with open(CSV_PATH, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            grupos[(row.get("model"), row.get("service"), row.get("operation"))].append(row)

    for (modelo, servico, op), rows in sorted(grupos.items(), key=lambda kv: -len(kv[1])):
        dur = [x for x in (_f(r.get("duration_seconds")) for r in rows) if x is not None]
        tps = [x for x in (_f(r.get("tokens_per_second")) for r in rows) if x]
        ctok = [x for x in (_f(r.get("completion_tokens")) for r in rows) if x is not None]
        ptok = [x for x in (_f(r.get("prompt_tokens")) for r in rows) if x is not None]
        fontes = defaultdict(int)
        for r in rows:
            fontes[r.get("token_source") or "tiktoken-estimate (pré-correção)"] += 1
        erros = sum(1 for r in rows if (r.get("success") or "").lower() == "no")
        print(f"\n{modelo} | {servico}/{op} — {len(rows)} chamadas ({erros} com erro)")
        if dur:
            print(f"   duração: média {st.mean(dur):.1f}s | mediana {st.median(dur):.1f}s | máx {max(dur):.1f}s")
        if ptok and ctok:
            print(f"   tokens: prompt méd {st.mean(ptok):.0f} | resposta méd {st.mean(ctok):.0f}")
        if tps:
            print(f"   tokens/s: média {st.mean(tps):.1f} | mediana {st.median(tps):.1f}")
        print(f"   fonte dos tokens: {dict(fontes)}")


def resumo_rca():
    print("\n" + "=" * 74)
    print(" [2] Flight recorder do RCA — durações e contadores por ronda")
    print("=" * 74)
    if not RCA_DIR.exists():
        print("(pasta não existe)")
        return
    dur_inv, tps_rondas, eval_rondas, thinking = [], [], [], 0
    n_inv = n_rondas = 0
    for jsonl in sorted(RCA_DIR.glob("rca_*.jsonl")):
        with open(jsonl, encoding="utf-8") as fh:
            for linha in fh:
                try:
                    reg = json.loads(linha)
                except json.JSONDecodeError:
                    continue
                n_inv += 1
                if reg.get("duracao_s") is not None:
                    dur_inv.append(float(reg["duracao_s"]))
                for ev in reg.get("trace_mcp") or []:
                    if ev.get("evento") == "ronda_meta":
                        n_rondas += 1
                        if ev.get("thinking_chars"):
                            thinking += 1
                        if ev.get("tokens_por_segundo"):
                            tps_rondas.append(float(ev["tokens_por_segundo"]))
                        if ev.get("eval_count"):
                            eval_rondas.append(float(ev["eval_count"]))
    print(f"Investigações: {n_inv} | rondas registadas: {n_rondas} "
          f"({thinking} com thinking visível)")
    if dur_inv:
        print(f"Duração/investigação: média {st.mean(dur_inv):.1f}s | mediana "
              f"{st.median(dur_inv):.1f}s | p90 {sorted(dur_inv)[int(0.9 * len(dur_inv))]:.1f}s")
    if tps_rondas:
        print(f"tokens/s de geração (contadores Ollama, pós-correção): média "
              f"{st.mean(tps_rondas):.1f} | mediana {st.median(tps_rondas):.1f} "
              f"({len(tps_rondas)} rondas)")
        print(f"tokens gerados/ronda: média {st.mean(eval_rondas):.0f}")
    else:
        print("tokens/s por ronda: (sem registos — só em investigações posteriores "
              "à correção de 2026-07-18)")


def verificacao_live(modelo: str):
    print("\n" + "=" * 74)
    print(f" [3] Verificação empírica — estimativa tiktoken vs contadores Ollama ({modelo})")
    print("=" * 74)
    import ollama
    import tiktoken

    prompt = ("Explica em português de Portugal, em cerca de 150 palavras, o que é "
              "movimento lateral em cibersegurança e porque é difícil de detetar.")
    resp = ollama.chat(model=modelo, messages=[{"role": "user", "content": prompt}])
    conteudo = resp["message"]["content"]

    enc = tiktoken.get_encoding("cl100k_base")
    est_prompt = len(enc.encode(prompt))
    est_resp = len(enc.encode(conteudo))

    real_prompt = resp.get("prompt_eval_count")
    real_resp = resp.get("eval_count")
    eval_dur = (resp.get("eval_duration") or 0) / 1e9
    total_dur = (resp.get("total_duration") or 0) / 1e9
    load_dur = (resp.get("load_duration") or 0) / 1e9

    print(f"prompt : estimado {est_prompt} vs real {real_prompt} "
          f"(erro {100 * (est_prompt - real_prompt) / real_prompt:+.1f}%)")
    print(f"resposta: estimado {est_resp} vs real {real_resp} "
          f"(erro {100 * (est_resp - real_resp) / real_resp:+.1f}%)")
    tps_real = real_resp / eval_dur if eval_dur else float("nan")
    tps_antigo = est_resp / total_dur if total_dur else float("nan")
    print(f"tokens/s REAL (eval_count/eval_duration):      {tps_real:.1f}")
    print(f"tokens/s MÉTODO ANTIGO (estimado/wall-time):   {tps_antigo:.1f}")
    print(f"   (wall-time {total_dur:.2f}s inclui load {load_dur:.2f}s + prompt processing "
          f"{(resp.get('prompt_eval_duration') or 0) / 1e9:.2f}s; geração pura {eval_dur:.2f}s)")


if __name__ == "__main__":
    resumo_csv()
    resumo_rca()
    if "--sem-live" not in sys.argv:
        modelo = "qwen2.5:1.5b"
        if "--modelo" in sys.argv:
            modelo = sys.argv[sys.argv.index("--modelo") + 1]
        try:
            verificacao_live(modelo)
        except Exception as e:
            print(f"[WARN] Verificação live falhou (Ollama?): {e}")
