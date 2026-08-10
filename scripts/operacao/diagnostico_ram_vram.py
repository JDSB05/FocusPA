"""Monitor de RAM/VRAM do pipeline Focuspa ao longo do tempo (Windows/WDDM-aware).

Separa o 1.º estagio (LogLLM = processos Python/torch do daemon+web) do 2.º estagio
(modelo gemma servido pelo Ollama = llama-server.exe), em RAM e VRAM, com timestamps.

PORQUE ESTE SCRIPT EXISTE (medido 2026-07-23/24):
  Quatro daemons acumulados esgotaram a VRAM e o Windows demoveu 6,25 GB dos pesos da
  gemma para RAM partilhada. A geracao caiu de 186,7 para 0,9 tok/s e cada investigacao
  RCA passou de 26 s para 89 min -- SEM UM UNICO ERRO no log. Nada no pipeline acusa
  esta falha; so a telemetria de recursos a mostra.

PORQUE NAO BASTA O /api/ps DO OLLAMA:
  Ele reporta a alocacao que PEDIU, nao a que o WDDM lhe concedeu. Durante todo o
  incidente jurou "derrame RAM/CPU ~0%" enquanto 28% do modelo estava fora da VRAM.
  A fonte de verdade e o contador do Windows "GPU Process Memory\\Shared Usage":
  se o llama-server tiver Shared > 0, o RCA JA esta degradado.

PORQUE win32pdh E NAO nvidia-smi:
  Em WDDM o nvidia-smi nao reporta VRAM por processo (coluna N/A) -- e por isso que a
  versao anterior deste script tinha de ESTIMAR a VRAM do LogLLM por subtracao. Os
  contadores PDH dao Dedicated (VRAM real) e Shared (derrame para RAM) por PID, exatos,
  em ~1 ms.

Uso:
  python scripts/operacao/diagnostico_ram_vram.py                 # monitoriza ate Ctrl+C (10s)
  python scripts/operacao/diagnostico_ram_vram.py --intervalo 5   # amostra de 5 em 5 s
  python scripts/operacao/diagnostico_ram_vram.py --dur 600       # para sozinho ao fim de 10 min
  python scripts/operacao/diagnostico_ram_vram.py --uma-vez       # so um retrato, sem monitorizar

Ctrl+C encerra e imprime o RESUMO DA SESSAO. As amostras ficam tambem em
logs/recursos/recursos_AAAAMMDD_HHMMSS.csv (formato longo, uma linha por processo e
amostra) para analise posterior.
"""
import argparse
import csv
import json
import os
import statistics as st
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
OLLAMA_URL = "http://localhost:11434"
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
CSV_DIR = PROJECT_ROOT / "logs" / "recursos"

# Limiares, calibrados em dois casos reais e opostos (ver CLAUDE.md):
#
#   SESSAO DEGRADADA (2026-07-23, 4 daemons):  gemma dedicada 16180 MB + partilhada
#     6252 MB = 27,9% do footprint fora da VRAM. RCA a 0,9 tok/s, 89 min/investigacao.
#   SESSAO SAUDAVEL (2026-07-24, 1 daemon):    gemma dedicada 22247 MB + partilhada
#     172 MB = 0,77%. RCA a 26,6 s/investigacao, ou seja, EM CHEIO na referencia.
#
# Ou seja: partilhada > 0 NAO significa degradacao -- ha sempre umas centenas de MB de
# buffers de staging. O que denuncia a democao dos PESOS e a FRACAO do modelo que esta
# fora da VRAM. Um alerta com limiar ">0" da falso positivo em 99% das amostras de uma
# sessao perfeitamente sa (erro cometido na 1.a versao deste script).
DERRAME_BENIGNO_MB = 512      # abaixo disto e sempre ruido de WDDM, nunca pesos
DERRAME_PCT_ALERTA = 5.0      # fracao do footprint do modelo fora da VRAM

# Folga de VRAM: indicador de RISCO, nao de falha. A sessao sa de 2026-07-24 correu
# 5h32 com mediana de 1614 MB livres e desempenho nominal -- pouca folga so quer dizer
# que nao cabe mais nada na GPU, nao que o que la esta va mal.
VRAM_LIVRE_FOLGA_MB = 2000
VRAM_POR_DAEMON_MB = 6400


# ==============================================================================
# RECOLHA
# ==============================================================================

def gpu_global() -> dict:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.total,memory.used,memory.free,utilization.gpu",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=15).stdout
        t, u, f, util = [int(x.strip()) for x in out.strip().splitlines()[0].split(",")]
        return {"total_mb": t, "used_mb": u, "free_mb": f, "util_pct": util}
    except Exception:
        return {}


def ollama_ps() -> list:
    try:
        with urllib.request.urlopen(f"{OLLAMA_URL}/api/ps", timeout=8) as r:
            return json.load(r).get("models", [])
    except Exception:
        return []


def vram_por_pid() -> dict:
    """{pid: {'ded_mb': int, 'shr_mb': int}} via contadores PDH do Windows.

    As instancias chamam-se pid_<PID>_luid_<ADAPTADOR>_phys_<N>. Ha mais do que um
    adaptador (a iGPU Intel tambem aparece), por isso ficamos so com o LUID que soma
    mais memoria dedicada -- que e sempre a GPU discreta onde correm os modelos.
    """
    try:
        import win32pdh
    except ImportError:
        return {}

    obj = "GPU Process Memory"
    try:
        _, instancias = win32pdh.EnumObjectItems(None, None, obj, win32pdh.PERF_DETAIL_WIZARD)
    except Exception:
        return {}

    query = win32pdh.OpenQuery()
    handles = {}
    try:
        for inst in set(instancias):
            for contador in ("Dedicated Usage", "Shared Usage"):
                try:
                    caminho = win32pdh.MakeCounterPath((None, obj, inst, None, -1, contador))
                    handles[(inst, contador)] = win32pdh.AddCounter(query, caminho)
                except Exception:
                    continue
        win32pdh.CollectQueryData(query)

        por_luid = defaultdict(lambda: defaultdict(lambda: {"ded_mb": 0, "shr_mb": 0}))
        totais_luid = defaultdict(int)
        for (inst, contador), handle in handles.items():
            try:
                _, valor = win32pdh.GetFormattedCounterValue(handle, win32pdh.PDH_FMT_LARGE)
            except Exception:
                continue
            partes = inst.split("_")
            try:
                pid = int(partes[1])
                luid = "_".join(partes[3:5])
            except (IndexError, ValueError):
                continue
            mb = int(valor) // (1024 * 1024)
            chave = "ded_mb" if contador == "Dedicated Usage" else "shr_mb"
            por_luid[luid][pid][chave] += mb
            if chave == "ded_mb":
                totais_luid[luid] += mb
    finally:
        try:
            win32pdh.CloseQuery(query)
        except Exception:
            pass

    if not totais_luid:
        return {}
    dominante = max(totais_luid, key=lambda k: totais_luid[k])
    return {pid: v for pid, v in por_luid[dominante].items() if v["ded_mb"] or v["shr_mb"]}


def classificar(name: str, cmd: str) -> str:
    h = (name + " " + cmd).lower()
    if "llama-server" in h or "ollama" in h:
        return "gemma / Ollama (2.o estagio RCA)"
    if "anomaly_service" in h:
        return "LogLLM daemon (1.o estagio + fila RCA)"
    if "app.app" in h or "flask" in h or "mcp_server" in h:
        return "Web/Flask/MCP (mesmo torch do LogLLM)"
    if "python" in h:
        return "Python (outro)"
    return "outro"


def processos_relevantes(vram: dict) -> list:
    """Processos do projeto com RAM (RSS exato) e VRAM (dedicada + derrame)."""
    try:
        import psutil
    except ImportError:
        return [{"erro": "psutil nao instalado (pip install psutil)"}]
    alvo = []
    for p in psutil.process_iter(["pid", "name"]):
        try:
            name = p.info["name"] or ""
            nl = name.lower()
            if not ("python" in nl or "llama-server" in nl or "ollama" in nl):
                continue
            cmd = " ".join(p.cmdline())
            cl = cmd.lower()
            if "python" in nl and not any(k in cl for k in
                    ("focuspa", "anomaly_service", "app.app", "mcp_server", "flask")):
                continue
            v = vram.get(p.pid, {})
            alvo.append({
                "pid": p.pid,
                "name": name,
                "rss_mb": int(p.memory_info().rss / (1024 * 1024)),
                "ded_mb": v.get("ded_mb", 0),
                "shr_mb": v.get("shr_mb", 0),
                "classe": classificar(name, cmd),
                "e_daemon": "anomaly_service" in cl,
            })
        except Exception:
            continue
    return sorted(alvo, key=lambda x: -(x.get("ded_mb", 0) + x.get("rss_mb", 0)))


def derrame_grave(shr_mb: int, pct: float) -> bool:
    """Distingue democao de pesos (grave) de buffers de staging (normal)."""
    return shr_mb > DERRAME_BENIGNO_MB and pct >= DERRAME_PCT_ALERTA


def snapshot() -> dict:
    vram = vram_por_pid()
    procs = processos_relevantes(vram)
    modelos = ollama_ps()
    # Derrame REAL da gemma: Shared dos processos do Ollama. E este o numero que
    # denuncia a degradacao, nao o size_vram do /api/ps -- mas so em fracao do
    # footprint, nao em absoluto (ver comentario dos limiares).
    shr = sum(p["shr_mb"] for p in procs if "Ollama" in p.get("classe", ""))
    ded = sum(p["ded_mb"] for p in procs if "Ollama" in p.get("classe", ""))
    pct = (shr / (shr + ded) * 100) if (shr + ded) else 0.0
    return {
        "ts": datetime.now(),
        "gpu": gpu_global(),
        "models": modelos,
        "procs": procs,
        "n_daemons": sum(1 for p in procs if p.get("e_daemon")),
        "gemma_shr_mb": shr,
        "gemma_ded_mb": ded,
        "gemma_shr_pct": round(pct, 2),
        "gemma_degradada": derrame_grave(shr, pct),
        "daemons_ded_mb": sum(p["ded_mb"] for p in procs if p.get("e_daemon")),
    }


# ==============================================================================
# IMPRESSAO
# ==============================================================================

def imprimir_detalhe(s: dict):
    g = s["gpu"]
    if g:
        pct = g["used_mb"] * 100 // g["total_mb"] if g["total_mb"] else 0
        print(f"GPU  total {g['total_mb']} MB | usado {g['used_mb']} MB ({pct}%) "
              f"| livre {g['free_mb']} MB | util {g['util_pct']}%")
    print("-" * 92)
    print(f"{'PID':>7}  {'RAM(MB)':>8}  {'VRAM(MB)':>9}  {'DERRAME':>8}  {'Classe':<38} {'Processo'}")
    for p in s["procs"]:
        if "erro" in p:
            print("  [nota]", p["erro"])
            continue
        derrame = f"{p['shr_mb']}" if p["shr_mb"] else "-"
        print(f"{p['pid']:>7}  {p['rss_mb']:>8}  {p['ded_mb']:>9}  {derrame:>8}  "
              f"{p['classe']:<38} {p['name']}")
    if s["models"]:
        print("-" * 92)
        print("Ollama /api/ps (declarado pelo Ollama -- NAO e fonte de verdade):")
        for m in s["models"]:
            size = m.get("size", 0) / (1024 ** 3)
            svram = m.get("size_vram", 0) / (1024 ** 3)
            print(f"  - {m.get('name'):<26} total {size:5.1f} GB | VRAM declarada {svram:5.1f} GB "
                  f"(expira {str(m.get('expires_at', '?'))[:19]})")
    avisos = alertas(s)
    for a in avisos:
        print(f"  [ALERTA] {a}")


def alertas(s: dict) -> list:
    out = []
    if s["gemma_degradada"]:
        out.append(f"DERRAME WDDM: {s['gemma_shr_mb']} MB ({s['gemma_shr_pct']}% do modelo) "
                   f"fora da VRAM -> o RCA esta a correr a uma fracao da velocidade.")
    if s["n_daemons"] > 1:
        out.append(f"{s['n_daemons']} daemons em simultaneo ({s['daemons_ded_mb']} MB de VRAM). "
                   f"So deve haver 1 -- desliga os extra na pagina /settings.")
    livre = s["gpu"].get("free_mb")
    if livre is not None and livre < VRAM_LIVRE_FOLGA_MB and s["gemma_ded_mb"]:
        out.append(f"[risco] So {livre} MB de VRAM livre: nao cabe mais nada na GPU. "
                   f"Nao e falha por si so -- e a margem que um 2.o daemon consumiria.")
    return out


def linha_compacta(s: dict) -> str:
    g = s["gpu"]
    livre = g.get("free_mb", 0)
    marca = "!!" if s["gemma_degradada"] else ("!" if livre < VRAM_LIVRE_FOLGA_MB else "  ")
    return (f"{s['ts']:%H:%M:%S} {marca} GPU {g.get('used_mb', 0):>5}/{g.get('total_mb', 0)} MB "
            f"livre {livre:>5} util {g.get('util_pct', 0):>3}% | "
            f"gemma {s['gemma_ded_mb']:>5} fora {s['gemma_shr_mb']:>5} "
            f"({s['gemma_shr_pct']:>5.2f}%) | "
            f"daemons {s['n_daemons']} ({s['daemons_ded_mb']:>5} MB)")


# ==============================================================================
# RESUMO DA SESSAO (Ctrl+C)
# ==============================================================================

def _stats(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return {"min": min(vals), "med": st.median(vals), "max": max(vals), "media": st.mean(vals)}


def _fmt_dur(seg):
    seg = int(seg)
    h, m, s = seg // 3600, (seg % 3600) // 60, seg % 60
    return f"{h}h {m:02d}m {s:02d}s" if h else (f"{m}m {s:02d}s" if m else f"{s}s")


def imprimir_resumo(amostras: list, eventos: list, csv_path: Path | None):
    print("\n" + "=" * 92)
    print(" RESUMO DA SESSAO -- RECURSOS (RAM / VRAM)")
    print("=" * 92)
    if not amostras:
        print(" Sem amostras recolhidas.")
        return

    t0, t1 = amostras[0]["ts"], amostras[-1]["ts"]
    dur = (t1 - t0).total_seconds()
    print(f" Periodo: {t0:%Y-%m-%d %H:%M:%S} -> {t1:%H:%M:%S}  ({_fmt_dur(dur)}, "
          f"{len(amostras)} amostras)")

    # --- GPU global
    g_used = _stats([a["gpu"].get("used_mb") for a in amostras])
    g_free = _stats([a["gpu"].get("free_mb") for a in amostras])
    g_util = _stats([a["gpu"].get("util_pct") for a in amostras])
    total = amostras[-1]["gpu"].get("total_mb", 0)
    print("\n" + "-" * 92)
    print(" [1] GPU GLOBAL")
    print("-" * 92)
    if g_used:
        print(f"   VRAM usada:  min {g_used['min']:>6} | mediana {g_used['med']:>7.0f} | "
              f"max {g_used['max']:>6} MB   (de {total} MB)")
        print(f"   VRAM livre:  min {g_free['min']:>6} | mediana {g_free['med']:>7.0f} | "
              f"max {g_free['max']:>6} MB")
        print(f"   Utilizacao:  min {g_util['min']:>6} | mediana {g_util['med']:>7.0f} | "
              f"max {g_util['max']:>6} %")
        abaixo = sum(1 for a in amostras if a["gpu"].get("free_mb", 9e9) < VRAM_LIVRE_FOLGA_MB)
        if abaixo:
            print(f"   Nota: {abaixo}/{len(amostras)} amostras ({abaixo*100//len(amostras)}%) com menos "
                  f"de {VRAM_LIVRE_FOLGA_MB} MB livres.")
            print(f"   Isto e falta de FOLGA, nao falha: a GPU esta cheia mas o que la esta pode")
            print(f"   estar a correr na perfeicao. Ver a seccao [2] para saber se esteve.")

    # --- Derrame: a seccao que decide se o RCA esteve degradado
    print("\n" + "-" * 92)
    print(" [2] DERRAME WDDM DA GEMMA  (o sinal que o /api/ps do Ollama nao da)")
    print("-" * 92)
    carregada = [a for a in amostras if a["gemma_ded_mb"] > 0]
    graves = [a for a in amostras if a["gemma_degradada"]]
    if not carregada:
        print("   A gemma nao esteve carregada no Ollama durante a sessao.")
    elif not graves:
        shr = _stats([a["gemma_shr_mb"] for a in carregada])
        pctv = _stats([a["gemma_shr_pct"] for a in carregada])
        ded = _stats([a["gemma_ded_mb"] for a in carregada])
        print("   OK -- nenhuma democao de pesos para RAM partilhada.")
        print(f"   VRAM dedicada:  mediana {ded['med']:>7.0f} MB  (footprint integro)")
        print(f"   Fora da VRAM:   mediana {shr['med']:>7.0f} MB = {pctv['med']:.2f}% do modelo "
              f"| max {shr['max']:.0f} MB = {pctv['max']:.2f}%")
        print(f"   Abaixo de {DERRAME_PCT_ALERTA:.0f}% sao buffers de staging, nao pesos: e o estado normal.")
        print("   O 2.o estagio correu a velocidade nominal (~187 tok/s, ~26 s por investigacao).")
    else:
        shr = _stats([a["gemma_shr_mb"] for a in graves])
        pctv = _stats([a["gemma_shr_pct"] for a in graves])
        pct_t = len(graves) * 100 // len(amostras)
        print(f"   ⚠ DEMOCAO DE PESOS em {len(graves)}/{len(amostras)} amostras ({pct_t}% do tempo).")
        print(f"   Fora da VRAM: mediana {shr['med']:>7.0f} MB = {pctv['med']:.1f}% do modelo "
              f"| max {shr['max']:.0f} MB = {pctv['max']:.1f}%")
        print(f"   Primeira ocorrencia: {graves[0]['ts']:%H:%M:%S}"
              f"   |   ultima: {graves[-1]['ts']:%H:%M:%S}")
        print("   IMPACTO MEDIDO: com 27,9% do modelo fora da VRAM, a geracao caiu para 0,9 tok/s")
        print("   (vs 186,7) e cada investigacao RCA para ~89 min (vs 26 s), SEM erros no log.")

    # --- Daemons
    print("\n" + "-" * 92)
    print(" [3] DAEMONS DE DETECAO")
    print("-" * 92)
    n_max = max(a["n_daemons"] for a in amostras)
    duplicados = [a for a in amostras if a["n_daemons"] > 1]
    print(f"   Maximo em simultaneo: {n_max}")
    if duplicados:
        pct = len(duplicados) * 100 // len(amostras)
        print(f"   ⚠ {len(duplicados)}/{len(amostras)} amostras ({pct}%) com MAIS DE UM daemon.")
        print(f"   Cada daemon extra rouba ~{VRAM_POR_DAEMON_MB} MB a gemma. Causa provavel do derrame acima.")
    elif n_max == 1:
        print("   OK -- um unico daemon durante toda a sessao.")
    else:
        print("   Nenhum daemon a correr durante a sessao.")

    # --- Por processo
    print("\n" + "-" * 92)
    print(" [4] POR PROCESSO  (VRAM dedicada e derrame exatos, via contadores WDDM)")
    print("-" * 92)
    agreg = defaultdict(lambda: {"rss": [], "ded": [], "shr": [], "visto": [], "classe": "", "nome": ""})
    for a in amostras:
        for p in a["procs"]:
            if "pid" not in p:
                continue
            d = agreg[p["pid"]]
            d["rss"].append(p["rss_mb"])
            d["ded"].append(p["ded_mb"])
            d["shr"].append(p["shr_mb"])
            d["visto"].append(a["ts"])
            d["classe"], d["nome"] = p["classe"], p["name"]
    print(f"   {'PID':>7} {'RAM max':>8} {'VRAM med':>9} {'VRAM max':>9} {'DERR max':>9}  "
          f"{'Visto de':>8} {'ate':>8}  Classe")
    for pid, d in sorted(agreg.items(), key=lambda kv: -max(kv[1]["ded"] or [0])):
        print(f"   {pid:>7} {max(d['rss']):>8} {st.median(d['ded']):>9.0f} {max(d['ded']):>9} "
              f"{max(d['shr']):>9}  {min(d['visto']):%H:%M:%S} {max(d['visto']):%H:%M:%S}  {d['classe']}")

    # --- Cronologia
    if eventos:
        print("\n" + "-" * 92)
        print(" [5] CRONOLOGIA DE EVENTOS")
        print("-" * 92)
        for ts, texto in eventos:
            print(f"   {ts:%H:%M:%S}  {texto}")

    # --- Veredicto
    print("\n" + "-" * 92)
    print(" [6] VEREDICTO")
    print("-" * 92)
    problemas = []
    if graves:
        problemas.append("houve democao de pesos da gemma para RAM partilhada -- o RCA esteve degradado")
    if duplicados:
        problemas.append(f"houve {n_max} daemons em simultaneo -- so deve haver 1")
    if problemas:
        for p in problemas:
            print(f"   ⚠ {p}")
        print("\n   Acao: desligar os daemons extra em /settings e confirmar que a democao")
        print("   desaparece antes de tirar conclusoes de desempenho desta sessao.")
    else:
        print("   OK -- sem democao de pesos e sem daemons duplicados.")
        print("   Os tempos de RCA desta sessao SAO comparaveis com os numeros de referencia.")
        if g_free and g_free["min"] < VRAM_LIVRE_FOLGA_MB:
            print(f"\n   Ressalva: a VRAM livre desceu a {g_free['min']} MB. A sessao correu bem,")
            print("   mas nao ha margem para um segundo daemon nem para outra aplicacao na GPU.")

    if csv_path:
        print(f"\n Amostras gravadas em: {csv_path}")
    print("=" * 92)


# ==============================================================================
# MAIN
# ==============================================================================

CSV_COLUNAS = ["ts", "gpu_total_mb", "gpu_used_mb", "gpu_free_mb", "gpu_util_pct",
               "n_daemons", "gemma_ded_mb", "gemma_shr_mb", "gemma_shr_pct",
               "gemma_degradada", "daemons_ded_mb",
               "pid", "processo", "classe", "rss_mb", "vram_ded_mb", "vram_shr_mb"]


def escrever_csv(writer, s: dict):
    base = {
        "ts": s["ts"].strftime("%Y-%m-%d %H:%M:%S"),
        "gpu_total_mb": s["gpu"].get("total_mb"),
        "gpu_used_mb": s["gpu"].get("used_mb"),
        "gpu_free_mb": s["gpu"].get("free_mb"),
        "gpu_util_pct": s["gpu"].get("util_pct"),
        "n_daemons": s["n_daemons"],
        "gemma_ded_mb": s["gemma_ded_mb"],
        "gemma_shr_mb": s["gemma_shr_mb"],
        "gemma_shr_pct": s["gemma_shr_pct"],
        "gemma_degradada": int(s["gemma_degradada"]),
        "daemons_ded_mb": s["daemons_ded_mb"],
    }
    for p in s["procs"]:
        if "pid" not in p:
            continue
        writer.writerow({**base, "pid": p["pid"], "processo": p["name"], "classe": p["classe"],
                         "rss_mb": p["rss_mb"], "vram_ded_mb": p["ded_mb"], "vram_shr_mb": p["shr_mb"]})


def detetar_eventos(anterior: dict | None, atual: dict) -> list:
    """Transicoes que interessam ao diagnostico, para a cronologia do resumo."""
    if anterior is None:
        return [f"inicio da monitorizacao: {atual['n_daemons']} daemon(s), "
                f"gemma {atual['gemma_ded_mb']} MB dedicados, "
                f"{atual['gemma_shr_mb']} MB fora ({atual['gemma_shr_pct']}%)"]
    ev = []
    if anterior["n_daemons"] != atual["n_daemons"]:
        ev.append(f"n.o de daemons: {anterior['n_daemons']} -> {atual['n_daemons']}")
    # So a democao de PESOS e evento; a oscilacao dos buffers de staging nao e.
    if not anterior["gemma_degradada"] and atual["gemma_degradada"]:
        ev.append(f"COMECOU A DEMOCAO DE PESOS da gemma "
                  f"({atual['gemma_shr_mb']} MB = {atual['gemma_shr_pct']}% fora da VRAM)")
    elif anterior["gemma_degradada"] and not atual["gemma_degradada"]:
        ev.append("democao de pesos terminou (modelo de volta a VRAM)")
    if bool(anterior["gemma_ded_mb"]) != bool(atual["gemma_ded_mb"]):
        ev.append("gemma carregada no Ollama" if atual["gemma_ded_mb"] else "gemma descarregada do Ollama")
    pids_antes = {p["pid"] for p in anterior["procs"] if "pid" in p}
    pids_agora = {p["pid"] for p in atual["procs"] if "pid" in p}
    for pid in sorted(pids_agora - pids_antes):
        cls = next((p["classe"] for p in atual["procs"] if p.get("pid") == pid), "?")
        ev.append(f"processo NOVO: PID {pid} ({cls})")
    for pid in sorted(pids_antes - pids_agora):
        cls = next((p["classe"] for p in anterior["procs"] if p.get("pid") == pid), "?")
        ev.append(f"processo TERMINOU: PID {pid} ({cls})")
    return ev


def main():
    ap = argparse.ArgumentParser(description="Monitor de RAM/VRAM do pipeline Focuspa.")
    ap.add_argument("--intervalo", "--watch", type=float, default=10, dest="intervalo",
                    help="segundos entre amostras (default 10)")
    ap.add_argument("--dur", type=float, default=0,
                    help="duracao total em segundos (0 = ate Ctrl+C)")
    ap.add_argument("--uma-vez", "--snapshot", action="store_true", dest="uma_vez",
                    help="imprime um unico retrato detalhado e sai")
    ap.add_argument("--detalhe-cada", type=int, default=30,
                    help="de quantas em quantas amostras repetir o quadro detalhado (0 = nunca)")
    ap.add_argument("--sem-csv", action="store_true", help="nao gravar o CSV de amostras")
    args = ap.parse_args()

    if args.uma_vez:
        imprimir_detalhe(snapshot())
        return

    csv_path, fh, writer = None, None, None
    if not args.sem_csv:
        CSV_DIR.mkdir(parents=True, exist_ok=True)
        csv_path = CSV_DIR / f"recursos_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        fh = open(csv_path, "w", encoding="utf-8", newline="")
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUNAS)
        writer.writeheader()

    print("=" * 92)
    print(" MONITOR DE RECURSOS -- Focuspa   (Ctrl+C para parar e ver o resumo)")
    print("=" * 92)
    print(f" Amostra de {args.intervalo:g} em {args.intervalo:g} s"
          + (f", durante {_fmt_dur(args.dur)}" if args.dur else ", ate Ctrl+C"))
    if csv_path:
        print(f" CSV: {csv_path}")
    print(f" Legenda: '!!' = democao de pesos da gemma (>{DERRAME_PCT_ALERTA:.0f}% fora da VRAM = RCA "
          f"degradado)   '!' = menos de {VRAM_LIVRE_FOLGA_MB} MB livres (sem folga, mas nao e falha)")
    print("-" * 92)

    amostras, eventos = [], []
    anterior = None
    t_fim = time.time() + args.dur if args.dur else None
    try:
        while True:
            s = snapshot()
            amostras.append(s)
            for texto in detetar_eventos(anterior, s):
                eventos.append((s["ts"], texto))
                print(f"   >>> {s['ts']:%H:%M:%S}  {texto}")
            anterior = s

            if writer:
                escrever_csv(writer, s)
                fh.flush()  # sobreviver a um fecho abrupto da consola

            if args.detalhe_cada and (len(amostras) - 1) % args.detalhe_cada == 0:
                print()
                imprimir_detalhe(s)
                print("-" * 92)
            else:
                print(linha_compacta(s))

            if t_fim and time.time() >= t_fim:
                break
            time.sleep(args.intervalo)
    except KeyboardInterrupt:
        print("\n[INTERRUPCAO] Monitorizacao parada pelo analista.")
    finally:
        if fh:
            fh.close()
        imprimir_resumo(amostras, eventos, csv_path)


if __name__ == "__main__":
    main()
