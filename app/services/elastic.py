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

def agrupar_logs_em_janelas_por_host(logs: list, max_seq: int = 128) -> list:
    """Agrupa um lote de logs em janelas POR MÁQUINA, ordenadas por SystemTime.

    Racional (paridade treino-inferência): o LogLLM é treinado com janelas
    causais de um único host (ver app/windows_dataset/gerar_janelas_lmd.py).
    Misturar hosts na mesma janela apresenta ao modelo sequências que nunca
    existiram em nenhuma máquina; a correlação inter-host pertence ao 2.º
    estágio (RCA/MCP), não ao classificador.

    Função pura e testável — não toca no Elasticsearch.
    """
    por_host: dict = {}
    for log_doc in logs:
        host = str(log_doc.get("Computer") or "unknown")
        por_host.setdefault(host, []).append(log_doc)

    janelas = []
    for host, docs in sorted(por_host.items()):
        # SystemTime ('YYYY-MM-DD hh:mm:ss.ffffff') ordena corretamente por
        # comparação lexicográfica; @timestamp vem degenerado ('00:00.1').
        docs.sort(key=lambda d: str(d.get("SystemTime") or d.get("@timestamp") or ""))

        atuais = []
        for doc in docs:
            atuais.append(doc)
            if len(atuais) == max_seq:
                janelas.append({
                    # Sufixo único: os timestamps do LMD podem colidir.
                    "window_id": f"win_{host}_{uuid.uuid4().hex[:8]}",
                    "host": host,
                    "logs": atuais,
                })
                atuais = []

        # Cauda parcial do host (mesma regra de tolerância de antes)
        if atuais and len(atuais) > (max_seq // 3):
            janelas.append({
                "window_id": f"win_{host}_{uuid.uuid4().hex[:8]}_tail",
                "host": host,
                "logs": atuais,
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

    janelas = agrupar_logs_em_janelas_por_host(logs, max_seq=max_seq)
    if janelas:
        hosts = sorted({j["host"] for j in janelas})
        print(f"[ELASTIC] Lote de {len(logs)} logs → {len(janelas)} janelas em {len(hosts)} host(s).")
    return janelas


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
        return doc
    except Exception as e:
        print(f"[ELASTIC] Erro ao procurar o log {es_id}: {e}")
        return {}
