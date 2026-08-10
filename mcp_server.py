"""
Adaptado a partir do exemplo do repo https://github.com/modelcontextprotocol/python-sdk:
    examples/snippets/servers/streamable_config.py
"""
# from app.controllers.rag_controller import es_search, _g, chroma_search

from mcp.server.fastmcp import FastMCP
import json
import os
import re
from elasticsearch import Elasticsearch
import requests

# ? ==================================================================================================================================== ? #

DEFAULT_INDEX_NAME = os.environ.get("ELASTICSEARCH_INDEX", os.environ.get("LMD_INDEX_NAME", "lmd-windows-logs-raw"))

def get_client() -> Elasticsearch:
    """Create an Elasticsearch client using environment vars."""
    url = os.environ.get('ELASTICSEARCH_URL', 'http://localhost:9200') # elasticsearch URL
    # health check
    req = requests.get(f"{url}/_cluster/health")
    if req.status_code != 200:
        print(f"[ERROR] Failed to connect to Elasticsearch at {url}: {req.text}")
        raise ValueError(f"Cannot connect to Elasticsearch at {url}")
    print(f"[INFO] Elasticsearch connected at {url}")
    return Elasticsearch(url)

def es_search(query_text: str, time_from: str | None = None, time_to: str | None = None, size: int = 20):
    """
    Se query_text for JSON válido, envia diretamente para ES.
    Caso contrário, faz pesquisa BM25 no campo 'message' com filtro temporal opcional.
    """
    try:
        # tentar interpretar como JSON
        body = json.loads(query_text)
        print("[INFO] Query ES recebida em formato JSON válido.")
        print(body)
    except json.JSONDecodeError:
        print("[INFO] Query ES não é JSON. A usar BM25.")
        print(f"[INFO] Query ES original: {query_text}")
        must = [{"match": {"message": {"query": query_text}}}]
        filter_terms = []
        if time_from or time_to:
            rng = {}
            if time_from: rng["gte"] = time_from
            if time_to:   rng["lte"] = time_to
            filter_terms.append({"range": {"@timestamp": rng}})
        body = {
            "query": {
                "bool": {
                    "must": must,
                    "filter": filter_terms
                }
            },
            "_source": [
                "@timestamp", "event.code", "winlog.event_id",
                "user.name", "message", "log.file.path"
            ],
            "size": size
        }

    try:
        res = es.search(index=DEFAULT_INDEX_NAME, body=body)
        hits = res.get("hits", {}).get("hits", [])
        print(f"[INFO] [Elasticsearch] Encontrados {len(hits)} resultados.")
        return [
            {**h["_source"], "_id": h["_id"], "_index": h["_index"]}
            for h in hits
        ]
    except Exception as e:
        print(f"[WARN] [Elasticsearch] {e}")
        return []

def chroma_search(query, top_k=5):
    print(f"[INFO] [Chroma] Iniciando pesquisa para: {query}")
    query_embedding = embed_fn([query])[0]
    results = chroma.get_or_create_collection("policies").query(
        query_embeddings=[query_embedding], n_results=top_k
    )
    documents_raw = results.get("documents") or [[]]
    metadatas_raw = results.get("metadatas") or results.get("metas") or [[]]
    distances_raw = results.get("distances") or [[]]

    documents = documents_raw[0] or []
    metadatas = metadatas_raw[0] or []
    distances = distances_raw[0] or []

    pairs = []
    def pick(lst, i):
        try:
            v = lst[i]
            return v[0] if isinstance(v, list) else v
        except Exception:
            return None

    for i in range(max(len(documents), len(metadatas), len(distances))):
        pairs.append({
            "text": pick(documents, i) or "",
            "meta": pick(metadatas, i) or {},
            "score": pick(distances, i) or 0.0
        })
    return pairs

def _g(d, path, default=None):
    cur = d
    for k in path.split('.'):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
    return cur if cur is not None else default

from sentence_transformers import SentenceTransformer

# Carregado uma vez, reutilizado
_model = SentenceTransformer("all-MiniLM-L6-v2")

def embed_fn(texts):
    """Recebe str ou lista[str], devolve lista[list[float]]"""
    if isinstance(texts, str):
        texts = [texts]
    return _model.encode(texts, convert_to_numpy=True).tolist()


es = get_client()

# ----------------------------------------------------------------------
# DIAGNÓSTICO DE ARRANQUE: torna visível QUAL índice está a ser consultado
# e se os documentos têm SystemTime utilizável. (A auditoria RCA de
# 2026-07-07 revelou 98.6% de pesquisas temporais vazias porque o índice
# consultado tinha docs sem SystemTime completo — ver reingest_lmd_index.py.)
# ----------------------------------------------------------------------
def _diagnostico_indice() -> None:
    try:
        total = es.count(index=DEFAULT_INDEX_NAME)["count"]
        com_st = es.count(
            index=DEFAULT_INDEX_NAME,
            body={"query": {"exists": {"field": "SystemTime"}}},
        )["count"]
        pct = (100.0 * com_st / total) if total else 0.0
        print(
            f"[INFO] Índice '{DEFAULT_INDEX_NAME}': {total} docs, "
            f"{com_st} ({pct:.1f}%) com SystemTime."
        )
        if pct < 99.0:
            print(
                "[WARN] Documentos sem SystemTime detetados — as pesquisas "
                "temporais vão falhar nesses docs. Corre reingest_lmd_index.py "
                "para reconstruir o índice com mapping de datas nativo."
            )
    except Exception as e:
        print(f"[WARN] Diagnóstico do índice falhou: {e}")


_diagnostico_indice()

import os
import chromadb
import traceback


chroma = chromadb.HttpClient(
    host=os.environ.get("CHROMA_HOST", "localhost"),
    port=int(os.environ.get("CHROMA_PORT", "8000")),
)

# ? ==================================================================================================================================== ? #


# Stateful server (maintains session state)
# A porta vem do ambiente (default 9400, o de sempre) para ser possível ter uma
# instância por índice: numa migração para outra organização, o RCA tem de pivotar
# no índice DESSA empresa (ELASTICSEARCH_INDEX) sem perturbar o servidor do LMD.
mcp_server = FastMCP("StatefulServer", port=int(os.environ.get("MCP_PORT", "9400")))

# Add a simple tool to demonstrate the server (Exemplo do repo MCP)
@mcp_server.tool()
def greet(name: str = "World") -> str:
    """Greet someone by name."""
    return f"Hello, {name}!"

# ----------------------------------------------------------------------
# Pesquisa de correlação parametrizada (substitui a ferramenta de DSL cru).
#
# Racional (dissertação): pedir a um LLM local que gere Elasticsearch DSL em
# JSON dentro de argumentos de função é frágil — escaping de backslashes,
# campos inventados (o modelo assumia ECS: 'user.name', 'event.code', que não
# existem no índice LMD) e queries truncadas produziam sempre 0 resultados.
# Com parâmetros simples, o DSL é construído no servidor com os CAMPOS REAIS
# do índice ('User', 'Computer', 'EventID', ... — mapeamento dinâmico com
# subcampos .keyword), tornando o pivot determinístico e barato em tokens.
# ----------------------------------------------------------------------

_CAMPOS_RUIDO_SYSMON = ("", "0", "0.0", "nan", "NaN", "None", "none", "-", "unknown", "Unknown", "N/A")


def _campo_sysmon(doc: dict, chave: str) -> str:
    val = doc.get(chave)
    s = str(val).strip() if val is not None else ""
    return s if s not in _CAMPOS_RUIDO_SYSMON else ""


def _formatar_hit_sysmon(doc: dict) -> str:
    """Formata um hit ES em linha compacta (mesmo estilo do prompt SOC).
    Não expõe _id: logs pivotados não pertencem ao index_map da janela."""
    ev = _campo_sysmon(doc, "EventID")
    try:
        ev = str(int(float(ev))) if ev else "?"
    except (ValueError, TypeError):
        pass
    # Omite valores ausentes em vez de emitir 'N/A' — cada token do payload
    # conta para o orçamento de contexto do modelo (auditoria RCA 2026-07-07:
    # 1900 tokens 'N/A' desperdiçados numa sessão).
    ts = _campo_sysmon(doc, "SystemTime") or _campo_sysmon(doc, "@timestamp")
    partes = []
    if ts:
        partes.append(ts)
    partes.append(f"EventID {ev}")
    u = _campo_sysmon(doc, "User")
    if u:
        partes.append(f"User: {u}")
    h = _campo_sysmon(doc, "Computer")
    if h:
        partes.append(f"Host: {h}")
    linha = " | ".join(partes)
    detalhes = []
    img = _campo_sysmon(doc, "Image") or _campo_sysmon(doc, "SourceImage")
    if img:
        detalhes.append(f"Image: {img}")
    cmd = _campo_sysmon(doc, "CommandLine")
    if cmd:
        detalhes.append(f"Cmd: {cmd}")
    parent = _campo_sysmon(doc, "ParentImage")
    if parent:
        detalhes.append(f"Parent: {parent}")
    pcmd = _campo_sysmon(doc, "ParentCommandLine")
    if pcmd and pcmd != parent:
        detalhes.append(f"ParentCmd: {pcmd}")
    tgt = (
        _campo_sysmon(doc, "TargetObject")
        or _campo_sysmon(doc, "TargetFilename")
        or _campo_sysmon(doc, "TargetImage")
    )
    if tgt:
        detalhes.append(f"Target: {tgt}")
    acesso = _campo_sysmon(doc, "GrantedAccess")
    if acesso:
        detalhes.append(f"Access: {acesso}")
    dns = _campo_sysmon(doc, "QueryName")
    if dns:
        detalhes.append(f"DNS: {dns}")
    reg_details = _campo_sysmon(doc, "Details")
    if reg_details:
        detalhes.append(f"Details: {reg_details[:120]}")
    dip = _campo_sysmon(doc, "DestinationIp")
    if dip:
        porta = _campo_sysmon(doc, "DestinationPort") or "?"
        try:
            porta = str(int(float(porta)))  # '443.0' → '443'
        except (ValueError, TypeError):
            pass
        detalhes.append(f"Dest: {dip}:{porta}")
    if detalhes:
        linha += "\n  " + " | ".join(detalhes)
    return linha


def _construir_query_correlacao(
    user: str, host: str, process: str, dest_ip: str,
    event_id: str, time_from: str, time_to: str,
) -> dict:
    filtros = []
    if user:
        filtros.append({"term": {"User.keyword": user}})
    if host:
        filtros.append({"term": {"Computer.keyword": host}})
    if dest_ip:
        filtros.append({"term": {"DestinationIp.keyword": dest_ip}})
    if event_id:
        ev = str(event_id).strip()
        # O ingest por CSV pode guardar '1' ou '1.0' — cobre ambos
        filtros.append({"terms": {"EventID.keyword": [ev, f"{ev}.0"]}})
    if process:
        padrao = f"*{process.strip()}*"
        filtros.append({
            "bool": {
                "should": [
                    {"wildcard": {"Image.keyword": {"value": padrao, "case_insensitive": True}}},
                    {"wildcard": {"SourceImage.keyword": {"value": padrao, "case_insensitive": True}}},
                    {"wildcard": {"TargetImage.keyword": {"value": padrao, "case_insensitive": True}}},
                    {"wildcard": {"CommandLine.keyword": {"value": padrao, "case_insensitive": True}}},
                ],
                "minimum_should_match": 1,
            }
        })
    if time_from or time_to:
        rng = {}
        if time_from:
            rng["gte"] = time_from
        if time_to:
            rng["lte"] = time_to
        # Range no campo de data NATIVO (mapping criado por reingest_lmd_index.py).
        # O 'format' cobre o formato do dataset ('2021-09-08 01:31:09.232586')
        # e ISO-8601 com 'T'/'Z' que o LLM tende a gerar.
        rng["format"] = _FORMATOS_DATA_ES
        filtros.append({"range": {"SystemTime": rng}})

    if not filtros:
        return {"query": {"match_all": {}}}
    return {"query": {"bool": {"filter": filtros}}}


_FORMATOS_DATA_ES = (
    "yyyy-MM-dd HH:mm:ss.SSSSSS||yyyy-MM-dd HH:mm:ss.SSS||"
    "yyyy-MM-dd HH:mm:ss||yyyy-MM-dd HH:mm||strict_date_optional_time"
)

# Datas geradas por LLM chegam ocasionalmente corrompidas a nível de token
# (observado empiricamente: '20int21-09-07T11:00:00.000Z', '20PH:00:00Z').
# Em vez de deixar o Elasticsearch rebentar ou devolver 0 resultados,
# extraímos a primeira data-hora plausível; se não existir, o filtro é
# descartado e o modelo é avisado no resultado.
_RE_DATA_PLAUSIVEL = re.compile(
    r"(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.(\d{1,6}))?"
)


def _sanear_tempo(valor: str) -> str | None:
    """Extrai 'YYYY-MM-DD HH:MM:SS[.ffffff]' de uma string possivelmente
    corrompida; devolve None se não houver data plausível."""
    m = _RE_DATA_PLAUSIVEL.search(str(valor or ""))
    if not m:
        return None
    data, hh, mm, ss, frac = m.groups()
    t = f"{data} {hh}:{mm}:{ss or '00'}"
    if frac:
        t += f".{frac}"
    return t


@mcp_server.tool()
def es_log_search_tool(
    user: str = "",
    host: str = "",
    process: str = "",
    dest_ip: str = "",
    event_id: str = "",
    time_from: str = "",
    time_to: str = "",
    es_limit: int = 20,
) -> str:
    """
    Pesquisa de correlação de logs Sysmon no Elasticsearch (índice LMD).
    Todos os filtros são opcionais e combinados com AND — usa APENAS os
    necessários para o pivot. NÃO escrevas Elasticsearch DSL.

    Args:
        user: Nome exato do utilizador, ex.: 'CORP\\joao.silva'.
        host: Nome exato do computador, ex.: 'WORKSTATION-07'.
        process: Nome ou fragmento de executável, procurado em Image, SourceImage, TargetImage e CommandLine, ex.: 'svch0st.exe'.
        dest_ip: IP de destino exato, ex.: '185.220.101.47'.
        event_id: EventID Sysmon, ex.: '1', '3', '10'.
        time_from: Limite temporal inicial, ex.: '2021-09-08 01:30:00' (ISO-8601 também aceite).
        time_to: Limite temporal final, ex.: '2021-09-08 02:00:00'.
        es_limit: Número máximo de resultados (default 20, máximo 50).
    """
    # Saneamento dos limites temporais (o LLM corrompe datas ocasionalmente).
    avisos = []
    tf, tt = None, None
    if str(time_from).strip():
        tf = _sanear_tempo(time_from)
        if tf is None:
            avisos.append(f"[aviso: time_from '{str(time_from)[:40]}' inválido — filtro ignorado]")
    if str(time_to).strip():
        tt = _sanear_tempo(time_to)
        if tt is None:
            avisos.append(f"[aviso: time_to '{str(time_to)[:40]}' inválido — filtro ignorado]")

    corpo = _construir_query_correlacao(
        user, host, process, dest_ip, event_id, tf or "", tt or ""
    )
    try:
        corpo["size"] = max(1, min(int(es_limit or 20), 50))
    except (ValueError, TypeError):
        corpo["size"] = 20
    corpo["sort"] = [
        {"SystemTime": {"order": "asc", "missing": "_last", "unmapped_type": "date"}}
    ]

    try:
        res = es.search(index=DEFAULT_INDEX_NAME, body=corpo)
        hits = res.get("hits", {}).get("hits", [])
    except Exception as e:
        # Compatibilidade com índices antigos onde SystemTime ainda é text
        # (sem mapping date): repete com comparação lexicográfica em .keyword,
        # cronologicamente correta no formato 'YYYY-MM-DD hh:mm:ss.ffffff'.
        try:
            for f in corpo["query"].get("bool", {}).get("filter", []):
                if "range" in f and "SystemTime" in f["range"]:
                    rng = f["range"].pop("SystemTime")
                    rng.pop("format", None)
                    f["range"]["SystemTime.keyword"] = rng
            corpo["sort"] = [{"SystemTime.keyword": {"order": "asc", "missing": "_last"}}]
            res = es.search(index=DEFAULT_INDEX_NAME, body=corpo)
            hits = res.get("hits", {}).get("hits", [])
        except Exception as e2:
            print(f"[WARN] [Elasticsearch] Pesquisa de correlação falhou: {e2}")
            return f"(erro na pesquisa ES: {e2})"

    print(f"[INFO] [Elasticsearch] Correlação: {len(hits)} resultado(s).")
    prefixo = ("\n".join(avisos) + "\n") if avisos else ""
    if not hits:
        return prefixo + (
            "(sem resultados para estes filtros — isto NÃO prova ausência de "
            "atividade; alarga a janela temporal ou remove um filtro antes de "
            "tentares novamente)"
        )

    blocos = [_formatar_hit_sysmon(h.get("_source", {})) for h in hits]
    return f"{prefixo}{len(hits)} resultado(s):\n" + "\n".join(blocos)

@mcp_server.tool()
def chroma_policy_search_tool(chroma_query: str, chroma_limit: int = 5) -> str:
    """
    Search the ChromaDB for relevant policy documents.

    Args:
        chroma_query (str): The search query.
        chroma_limit (int): The number of top results to return, having a default of 5.
    """
    chroma_blocks: list[str] = []
    if chroma_limit > 0:
        chroma_pairs = chroma_search(chroma_query, top_k=chroma_limit)
        chroma_blocks = [f"[POLICY]\n{p['text']}" for p in chroma_pairs if p.get("text")]

    return " ".join(chroma_blocks)


if __name__ == "__main__":
    mcp_server.run(transport="streamable-http")




# E possivel mudar a forma como as mcp tools sao apresentadas ao mcp client

# @mcp_server.list_tools()
# async def handle_list_tools() -> list[mcp.types.Tool]:
#     """List available tools."""
#     return [
#         mcp.types.Tool(
#             name="query_db",
#             description="Query the database",
#             inputSchema={
#                 "type": "object",
#                 "properties": {"query": {"type": "string", "description": "SQL query to execute"}},
#                 "required": ["query"],
#             },
#         )
#     ]
