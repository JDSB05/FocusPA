import os
import re
import requests
import random
import uuid
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch, helpers

# ==========================================
# CLIENTE ELASTICSEARCH (Conexão e Health Check)
# ==========================================
def get_client() -> Elasticsearch:
    """Create an Elasticsearch client using environment vars."""
    url = os.environ.get('ELASTICSEARCH_URL', 'http://localhost:9200') # elasticsearch URL
    # health check
    try:
        req = requests.get(f"{url}/_cluster/health", timeout=5)
        if req.status_code != 200:
            print(f"[ERROR] Failed to connect to Elasticsearch at {url}: {req.text}")
            raise ValueError(f"Cannot connect to Elasticsearch at {url}")
        print(f"[INFO] Elasticsearch connected at {url}")
    except Exception as e:
        print(f"[ERROR] Connection check failed for Elasticsearch at {url}: {e}")
        # Retorna na mesma para que o erro seja tratado pelo chamador

    return Elasticsearch(url)

# ==========================================
# LAZY LOADING (Para inicialização segura)
# ==========================================
_es_client = None

def get_es_client():
    """Obtém ou cria o cliente de ElasticSearch de forma Lazy."""
    global _es_client
    if _es_client is None:
        _es_client = get_client()
    return _es_client

class LazyElasticsearchClient:
    def __getattr__(self, name):
        return getattr(get_es_client(), name)

es = LazyElasticsearchClient()


# ==========================================
# GESTÃO DE ESTADO (Para Simulação no Daemon)
# ==========================================
# Mantém um checkpoint de paginação estável entre ciclos do Daemon
_lmd_search_after = None


# ==========================================
# FUNÇÕES CORE PARA O LMD (WINDOWS SYSMON)
# ==========================================

def _overlap_config(max_seq: int) -> int:
    """Lê LMD_WINDOW_OVERLAP do ambiente: nº de logs partilhados entre janelas
    consecutivas do mesmo host, ou percentagem da janela (ex.: '50%').

    0 (default) = janelas disjuntas, comportamento clássico. Com overlap O,
    o passo entre janelas é (max_seq - O): qualquer cadeia de ataque com até
    O eventos aparece COMPLETA em pelo menos uma janela, em vez de poder
    ficar fragmentada na fronteira entre duas (metade do sinal em cada, e o
    LogLLM pode falhar ambas). Custo: ~max_seq/(max_seq-O)× mais janelas por
    lote — mais deteções (barato) e mais investigações RCA sobre evidência
    parcialmente repetida (caro); as métricas do auditor contam cada janela,
    pelo que sessões com overlap diferente não são diretamente comparáveis.
    """
    raw = str(os.environ.get("LMD_WINDOW_OVERLAP", "0")).strip()
    try:
        if raw.endswith("%"):
            n = int(max_seq * float(raw[:-1]) / 100.0)
        else:
            n = int(float(raw))
    except ValueError:
        print(f"[ELASTIC][WARN] LMD_WINDOW_OVERLAP inválido ('{raw}') — a usar 0.", flush=True)
        return 0
    return max(0, min(n, max_seq - 1))


def agrupar_logs_em_janelas_por_host(logs: list, max_seq: int = 128, overlap: int | None = None) -> list:
    """Agrupa um lote de logs em janelas POR MÁQUINA, ordenadas por SystemTime.

    Racional (paridade treino-inferência): o LogLLM é treinado com janelas
    causais de um único host (ver scripts/gerar_janelas_lmd.py).
    Misturar hosts na mesma janela apresenta ao modelo sequências que nunca
    existiram em nenhuma máquina; a correlação inter-host pertence ao 2.º
    estágio (RCA/MCP), não ao classificador.

    overlap: nº de logs partilhados entre janelas consecutivas (deslizantes).
    None = ler de LMD_WINDOW_OVERLAP (ver _overlap_config). O overlap opera
    dentro de cada lote/ciclo; entre ciclos o cursor search_after avança sem
    repetir logs, pelo que não há sobreposição entre ciclos.

    Função pura e testável — não toca no Elasticsearch.
    """
    if overlap is None:
        overlap = _overlap_config(max_seq)
    passo = max(1, max_seq - overlap)

    por_host: dict = {}
    for log_doc in logs:
        host = str(log_doc.get("Computer") or "unknown")
        por_host.setdefault(host, []).append(log_doc)

    janelas = []
    for host, docs in sorted(por_host.items()):
        # SystemTime ('YYYY-MM-DD hh:mm:ss.ffffff') ordena corretamente por
        # comparação lexicográfica; @timestamp vem degenerado ('00:00.1').
        docs.sort(key=lambda d: str(d.get("SystemTime") or d.get("@timestamp") or ""))

        fim_ultima = 0  # fim (exclusivo) da última janela completa emitida
        i = 0
        while i + max_seq <= len(docs):
            janelas.append({
                # Sufixo único: os timestamps do LMD podem colidir.
                "window_id": f"win_{host}_{uuid.uuid4().hex[:8]}",
                "host": host,
                "logs": docs[i:i + max_seq],
            })
            fim_ultima = i + max_seq
            i += passo

        # Cauda: logs ainda não cobertos por nenhuma janela completa
        # (mesma regra de tolerância de antes: só se tiver massa suficiente).
        resto = docs[fim_ultima:]
        if resto and len(resto) > (max_seq // 3):
            janelas.append({
                "window_id": f"win_{host}_{uuid.uuid4().hex[:8]}_tail",
                "host": host,
                "logs": resto,
            })

    return janelas


def get_recent_lmd_windows(index_name: str = "lmd-windows-logs-raw", minutos: int = 5, max_seq: int = 128) -> list:
    """
    Simula o fluxo de tempo num SOC real. A cada chamada, usa paginação por
    search_after para ir buscar o próximo lote cronológico de logs, que é
    depois agrupado em janelas POR MÁQUINA (ver agrupar_logs_em_janelas_por_host).
    """
    global _lmd_search_after
    cliente = get_es_client()

    # Quantidade de logs a puxar por ciclo (ex: 10 janelas de 128 logs = 1280 logs)
    lote_tamanho = max_seq * 10

    try:
        query = {
            "query": {"match_all": {}},
            "sort": [
                # SystemTime é o único campo temporal completo do LMD; a ordem
                # lexicográfica em .keyword é cronologicamente correta neste
                # formato. (@timestamp vem truncado, ex.: '00:00.1'.)
                {"SystemTime.keyword": {"order": "asc"}},
                {"_shard_doc": {"order": "asc"}}
            ]
        }

        if _lmd_search_after:
            query["search_after"] = _lmd_search_after

        res = cliente.search(index=index_name, body=query, size=lote_tamanho)
        hits = res['hits']['hits']

        if hits:
            _lmd_search_after = hits[-1].get('sort', _lmd_search_after)

    except Exception as e:
        print(f"[ELASTIC] Aviso: Paginação falhou. A reiniciar cursor. Erro: {e}")
        _lmd_search_after = None
        return []

    if not hits:
        print("[ELASTIC] Fim dos dados alcançado. Não há mais logs novos.")
        return []

    logs = []
    for hit in hits:
        log_doc = hit.get('_source', {})
        # FUNDAMENTAL: Preservar o ID real do elastic para a forense do DeepSeek
        log_doc['es_id'] = hit['_id']
        logs.append(log_doc)

    overlap = _overlap_config(max_seq)
    janelas = agrupar_logs_em_janelas_por_host(logs, max_seq=max_seq, overlap=overlap)
    if janelas:
        hosts = sorted({j["host"] for j in janelas})
        info_overlap = f", overlap {overlap} logs" if overlap else ""
        print(f"[ELASTIC] Lote de {len(logs)} logs → {len(janelas)} janelas em {len(hosts)} host(s){info_overlap}.")
    return janelas


def clean_log_dict(doc: dict) -> dict:
    """
    Higieniza os campos numéricos de um log (dict), convertendo strings decimais como
    "13.0", "25058.0", "0.0" em números inteiros limpos ("13", "25058", "0").
    """
    if not isinstance(doc, dict):
        return doc

    cleaned = {}
    for k, v in doc.items():
        if isinstance(v, str):
            val = v.strip()
            if val.endswith(".0") and val[:-2].replace("-", "").isdigit():
                cleaned[k] = val[:-2]
            else:
                cleaned[k] = v
        elif isinstance(v, float) and v.is_integer():
            cleaned[k] = str(int(v))
        else:
            cleaned[k] = v
    return cleaned


def get_log_individual_by_id(es_id: str, index_name: str = "lmd-windows-logs-raw") -> dict:
    """
    Recupera um log específico e isolado usando o seu ID do Elastic.
    Útil para a interface web (controladores) ou investigações posteriores.
    """
    cliente = get_es_client()
    try:
        res = cliente.get(index=index_name, id=es_id)
        doc = res.get('_source', {})
        doc['es_id'] = res['_id']
        return clean_log_dict(doc)
    except Exception as e:
        print(f"[ELASTIC] Erro ao procurar o log {es_id}: {e}")
        return {}


def get_logs_by_ids(es_ids: list, index_name: str = "lmd-windows-logs-raw") -> list:
    """Recupera vários logs pelos seus es_ids (mget), preservando a ordem pedida.
    Usado para reconstruir a janela de deteção completa das anomalias win_*.
    Documentos em falta (ex.: reindexação) são simplesmente omitidos.
    """
    ids = [str(i) for i in (es_ids or []) if i and str(i) != "N/A"]
    if not ids:
        return []
    cliente = get_es_client()
    try:
        res = cliente.mget(index=index_name, body={"ids": ids})
        docs = []
        for d in res.get('docs', []):
            if d.get('found'):
                src = d.get('_source', {}) or {}
                src['es_id'] = d['_id']
                docs.append(clean_log_dict(src))
        return docs
    except Exception as e:
        print(f"[ELASTIC] Erro no mget de {len(ids)} logs: {e}")
        return []
