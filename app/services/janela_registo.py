"""
janela_registo.py
=================
Identidade de conteúdo das janelas e registo do que já foi investigado.

PROBLEMA QUE RESOLVE
--------------------
O `window_id` das janelas é `uuid.uuid4()` (elastic.py), gerado ao acaso a cada
extração: a mesma janela extraída em duas sessões recebe dois identificadores
diferentes e é investigada duas vezes. Medido a 2026-07-27 sobre o flight recorder:
**5322 investigações para 1088 janelas de conteúdo distinto — 4234 repetições
(80 %), cerca de 31 h de GPU**.

PORQUE NÃO SE USA O CONTEÚDO DOS LOGS
-------------------------------------
Duas janelas podem ter texto idêntico por coincidência (128 eventos de rotina
iguais, em períodos diferentes) sem serem a mesma janela. A identidade usada é
por isso o conjunto dos `_id` do Elasticsearch: documentos distintos têm `_id`
distintos, pelo que a coincidência textual deixa de ser possível por construção,
e não por heurística. Funciona também com `LMD_WINDOW_OVERLAP`: janelas
sobrepostas partilham eventos mas o conjunto difere, logo a identidade difere.

PORQUE A CHAVE INCLUI PROMPT E MODELO
-------------------------------------
Saltar uma janela só é correto se a investigação fosse produzir o mesmo resultado.
Depois de alterar o prompt SOC, os atributos enviados ou o modelo, a resposta muda
— e saltar apagaria justamente a comparação que se quer fazer. A chave de registo
inclui, por isso, uma assinatura da configuração de análise.

POR OMISSÃO ESTÁ DESLIGADO
--------------------------
`RCA_SKIP_JANELAS_REPETIDAS=0`. Durante a avaliação do RCA as repetições são dados:
foi delas que saiu a medição de estabilidade do investigador (mesmo conteúdo,
veredicto diferente em 54 % dos casos). A identidade é sempre calculada e
registada; só o *salto* é opcional.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
REGISTO_PATH = PROJECT_ROOT / "logs" / "daemon" / "janelas_investigadas.json"

_lock = threading.Lock()
_cache: dict | None = None


def skip_ativo() -> bool:
    """Lido a cada chamada para que a página /settings tenha efeito sem reiniciar."""
    return str(os.environ.get("RCA_SKIP_JANELAS_REPETIDAS", "0")).strip().lower() in ("1", "true", "yes")


def _assinatura_analise() -> str:
    """Identifica a configuração que determina o resultado da investigação.

    Se qualquer destes mudar, a mesma janela deve ser reinvestigada.
    """
    partes = [
        os.environ.get("LLM_MODEL", "?"),
        os.environ.get("SOC_MIN_PIVOTS", "?"),
        os.environ.get("LLM_MAX_ROUNDS", "?"),
        os.environ.get("LLM_NUM_CTX", "?"),
    ]
    try:  # versão do prompt: muda sempre que o prompt SOC for editado
        from app.services.soc_investigator import SOC_L3_SYSTEM_PROMPT
        partes.append(hashlib.sha1(SOC_L3_SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:8])
    except Exception:
        partes.append("prompt?")
    return hashlib.sha1("|".join(partes).encode("utf-8")).hexdigest()[:12]


def id_conteudo(host: str | None, es_ids) -> str | None:
    """Identidade da janela: host + conjunto ordenado dos _id do Elasticsearch.

    Devolve None quando não há es_ids utilizáveis (janelas sintéticas, testes),
    caso em que o chamador deve investigar sempre — nunca saltar por omissão.
    """
    validos = sorted({str(e) for e in (es_ids or []) if e and str(e) != "N/A"})
    if not validos:
        return None
    bruto = f"{host or '?'}|" + "|".join(validos)
    return hashlib.sha1(bruto.encode("utf-8")).hexdigest()


def _carregar() -> dict:
    global _cache
    if _cache is None:
        try:
            _cache = json.loads(REGISTO_PATH.read_text(encoding="utf-8"))
        except Exception:
            _cache = {}
    return _cache


def ja_investigada(cid: str | None) -> dict | None:
    """Registo anterior desta janela SOB A MESMA configuração, ou None."""
    if not cid:
        return None
    with _lock:
        return _carregar().get(f"{cid}:{_assinatura_analise()}")


def registar(cid: str | None, window_id: str, veredicto: str | None = None) -> None:
    """Marca a janela como investigada. Escreve sempre, mesmo com o salto desligado,
    para que ligar a opção mais tarde já encontre histórico."""
    if not cid:
        return
    import time
    with _lock:
        reg = _carregar()
        reg[f"{cid}:{_assinatura_analise()}"] = {
            "window_id": window_id,
            "veredicto": veredicto,
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            REGISTO_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp = REGISTO_PATH.with_suffix(".tmp")
            tmp.write_text(json.dumps(reg, indent=1), encoding="utf-8")
            tmp.replace(REGISTO_PATH)  # escrita atómica
        except Exception as e:
            print(f"[JANELA][WARN] não foi possível gravar o registo: {e}", flush=True)


def estatisticas() -> dict:
    with _lock:
        return {"janelas_registadas": len(_carregar()), "skip_ativo": skip_ativo()}
