# /controllers/rag_controller.py
from datetime import datetime
from contextlib import nullcontext
import os
from pathlib import Path
import re
import json
import requests
from ollama import Client

from sentence_transformers import util
from sentence_transformers import SentenceTransformer

from app.services.embeddings import embed as embed_fn
from app.services.chroma_client import get_chroma_client
from app.services.elastic import es
from app.utils.metrics import LLMRunMetrics, count_tokens
from dotenv import load_dotenv

import mcp
from mcp import ClientSession as MCPClientSession
from mcp import Tool as MCPTool

# Reutiliza a infraestrutura agentica do motor SOC (compactação de resultados,
# estimativa de tokens e conversão MCP→Ollama) para manter o prompt eficiente
# e o comportamento consistente entre o daemon e o chat.
from app.services.soc_investigator import (
    compactar_resultado_ferramenta,
    _estimar_tokens,
    _mcp_tool_to_ollama,
    CHARS_PER_TOKEN,
)

# ===== Config =====

load_dotenv(dotenv_path='../.env')

EMBED_MODEL = os.environ.get(
    "EMBED_MODEL",
    "sentence-transformers/all-MiniLM-L6-v2"
    # alternativa: "PORTULAN/serafim-900m-portuguese-pt-sentence-encoder" (requiere configuración especial)
    # alternativa mínima (multilingue): "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
)
LLM_URL = os.environ.get("LLM_URL", "http://localhost:11434")
LLM_MODEL = os.environ.get("LLM_MODEL", "deepseek-r1")
LLM_MODEL_LIGHT = os.environ.get("LLM_MODEL_LIGHT", "deepseek-coder-v2")
DEFAULT_INDEX_NAME = os.environ.get("ELASTICSEARCH_INDEX", os.environ.get("LMD_INDEX_NAME", "lmd-windows-logs-raw"))

# --- Chat agentico com MCP (mesma filosofia do soc_investigator) ---
CHAT_LLM_MODEL = os.environ.get("CHAT_LLM_MODEL", "qwen2.5:32b")
CHAT_MAX_ROUNDS = int(os.environ.get("CHAT_MAX_ROUNDS", "4"))
CHAT_NUM_CTX = int(os.environ.get("CHAT_NUM_CTX", "16384"))
CHAT_CTX_BUDGET_RATIO = float(os.environ.get("CHAT_CTX_BUDGET_RATIO", "0.80"))

ollama = Client(
  host=LLM_URL,
  headers={'x-some-header': 'some-value'}
)

# ===== Embeddings - Lazy initialization =====
embedder = None
_embedder_initialized = False

def get_embedder():
    """Lazy initialization del embedder para evitar problemas de carga en import."""
    global embedder, _embedder_initialized
    
    if _embedder_initialized:
        return embedder
    
    try:
        print(f"[INFO] Cargando embedder model: {EMBED_MODEL}")
        embedder = SentenceTransformer(EMBED_MODEL)
        _embedder_initialized = True
        print(f"[OK] Embedder cargado exitosamente")
        return embedder
    except Exception as e:
        print(f"[ERROR] Error cargando embedder: {e}")
        _embedder_initialized = True
        embedder = None
        return None

# ===== Metrics helpers =====

def _parse_limit(value, default: int) -> int:
    try:
        if value is None:
            return default
        return max(int(value), 0)
    except (TypeError, ValueError):
        return default


def get_context_limits(
    max_es_logs: int | None = None,
    max_chroma_chunks: int | None = None,
) -> tuple[int, int]:
    """Resolve how many ES logs and Chroma chunks should be used."""

    default_es = _parse_limit(os.environ.get("RAG_ES_LOG_LIMIT"), 20)
    default_chroma = _parse_limit(os.environ.get("RAG_CHROMA_LIMIT"), 5)

    es_limit = _parse_limit(max_es_logs, default_es)
    chroma_limit = _parse_limit(max_chroma_chunks, default_chroma)
    return es_limit, chroma_limit


def prepare_rag_context(
    *,
    natural_question: str,
    refined_query: str,
    es_limit: int,
    chroma_limit: int,
    time_from: str | None = None,
    time_to: str | None = None,
) -> dict:
    """Fetch context from Elasticsearch and Chroma respecting the limits."""

    es_blocks: list[str] = []
    if es_limit > 0:
        es_docs = es_search(refined_query, time_from=time_from, time_to=time_to, size=es_limit)
        es_blocks = [
            f"@timestamp={d.get('@timestamp')} event.code={_g(d,'event.code')} "
            f"winlog.event_id={_g(d,'winlog.event_id')} user.name={_g(d,'user.name')}\n{d.get('message','')}"
            for d in es_docs
        ]

    chroma_blocks: list[str] = []
    if chroma_limit > 0:
        chroma_pairs = chroma_search(natural_question, top_k=chroma_limit)
        chroma_blocks = [f"[POLICY]\n{p['text']}" for p in chroma_pairs if p.get("text")]

    context_blocks = es_blocks + chroma_blocks
    context_text = "\n\n---\n\n".join(context_blocks[:12])

    return {
        "es_blocks": es_blocks,
        "chroma_blocks": chroma_blocks,
        "context_blocks": context_blocks,
        "context_text": context_text,
    }


def _format_messages_for_metrics(messages: list[dict]) -> str:
    parts = []
    for msg in messages:
        role = (msg.get("role") or "user").lower()
        content = msg.get("content") or ""
        parts.append(f"{role}: {content}")
    return "\n\n".join(parts)

# ===== Util =====
def delete_think(text: str) -> str:
    return re.sub(r'<think>[\s\S]*?</think>', '', text, flags=re.IGNORECASE)

def delete_think_stream(chunks):
    """
    Recebe um iterável/gerador de chunks e devolve-os removendo <think>...</think>.
    Suporta tags partidas entre chunks.
    """
    inside_think = False
    buffer = ""

    for chunk in chunks:
        if not chunk:
            continue

        i = 0
        while i < len(chunk):
            if not inside_think:
                start_tag = chunk.find("<think>", i)
                if start_tag == -1:
                    buffer += chunk[i:]
                    break
                else:
                    buffer += chunk[i:start_tag]
                    inside_think = True
                    i = start_tag + len("<think>")
            else:
                end_tag = chunk.find("</think>", i)
                if end_tag == -1:
                    # ainda dentro de <think>, descarta até vir o fecho
                    break
                else:
                    inside_think = False
                    i = end_tag + len("</think>")

        if buffer:
            yield buffer
            buffer = ""

    # flush final se sobrou texto
    if buffer:
        yield buffer


def is_nullish_query(text: str) -> bool:
    if text is None:
        return True
    t = str(text).strip()
    t = t.strip('`"\' \n\r\t').lower()
    return t == "null" or t == ""

def strip_json_markdown(text: str) -> str:
    """
    Remove blocos de código markdown como ```json ... ``` ou ``` ... ```.
    Retorna apenas o conteúdo JSON puro.
    """
    if not text:
        return text

    # remover ```json ... ```
    if text.strip().startswith("```"):
        lines = text.strip().splitlines()
        # remove primeira e última linha se forem fences ```
        if lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines)

    return text.strip()

def build_es_query_from_events(events_json):
    if isinstance(events_json, str):
        try:
            events = json.loads(events_json)
        except Exception:
            events = [events_json]
    elif isinstance(events_json, dict):
        events = [events_json]
    else:
        events = events_json or []

    should = []
    for event in events:
        if isinstance(event, dict):
            txt = event.get("event") or event.get("message") or event.get("description") or ""
        else:
            txt = str(event)
        if txt:
            should.append({"match": {"message": {"query": txt}}})

    return {"query": {"bool": {"should": should}}} if should else {"query": {"match_none": {}}}

def _g(d, path, default=None):
    cur = d
    for k in path.split('.'):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
    return cur if cur is not None else default

# ===== LLM (não-stream, compat) =====

def ask_llm(
    prompt: str,
    model: str,
    *,
    format: str | None = None,       # <-- NOVO: Opcional (ex: "json")
    options: dict | None = None,     # <-- NOVO: Opcional (hiperparâmetros como temperature, top_p)
    metrics_service: str | None = None,
    metrics_operation: str | None = None,
    metrics_extra: dict | None = None,
    metrics_prompt: str | None = None,
) -> str:
    metrics_obj: LLMRunMetrics | None = None
    try:
        print(f"[ask_llm] Enviando prompt para modelo '{model}'...")
        prompt = prompt.lstrip("\u0001")

        extra = dict(metrics_extra or {})
        metrics_prompt_text = metrics_prompt or prompt
        metrics_cm = (
            LLMRunMetrics(
                model=model,
                prompt_text=metrics_prompt_text,
                service=metrics_service,
                operation=metrics_operation,
                extra=extra,
            )
            if metrics_service and metrics_operation
            else nullcontext()
        )

        with metrics_cm as metrics_ctx:
            metrics_obj = metrics_ctx if isinstance(metrics_ctx, LLMRunMetrics) else None
            try:
                # Construção dinâmica dos argumentos do Ollama.
                # Isto evita passar chaves com valor None, que podem quebrar o cliente do Ollama.
                ollama_kwargs = {
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}]
                }
                
                if format:
                    ollama_kwargs["format"] = format
                    
                if options:
                    ollama_kwargs["options"] = options

                # Realiza a chamada HTTP para o container do Ollama
                response = ollama.chat(**ollama_kwargs)

                # Extrair a resposta do LLM
                if "message" in response and "content" in response["message"]:
                    answer = response["message"]["content"]
                elif "response" in response:
                    answer = response["response"]
                else:
                    raise RuntimeError(f"Resposta inesperada do LLM: {response}")

                print(f"[ask_llm] Resposta recebida do LLM: {answer}")
                cleaned = delete_think(answer)
                if metrics_obj:
                    metrics_obj.set_ollama_stats(response)
                    metrics_obj.set_response_text(cleaned)
                    if cleaned.strip().startswith("❌"):
                        metrics_obj.mark_success(False, cleaned.strip())
                return cleaned

            except Exception as e:
                error_text = f"❌ Erro ao contactar o LLM: {e}"
                if metrics_obj:
                    metrics_obj.set_response_text(error_text)
                    metrics_obj.mark_success(False, str(e))
                return error_text

    except Exception as e:
        error_text = f"❌ Erro ao contactar o LLM: {e}"
        if metrics_obj:
            metrics_obj.set_response_text(error_text)
            metrics_obj.mark_success(False, str(e))
        return error_text

# ===== LLM (stream) =====
def ask_llm_stream(
    prompt: str | None = None,
    model: str = LLM_MODEL,
    messages: list[dict] | None = None,
    *,
    metrics_service: str | None = None,
    metrics_operation: str | None = None,
    metrics_extra: dict | None = None,
    metrics_prompt: str | None = None,
):
    """
    Stream de resposta do LLM via biblioteca ollama.
    Se `messages` vier do browser, envia-as tal como estão (formato chat):
      [{"role":"system"|"user"|"assistant", "content":"..."}]
    Caso contrário, usa um único prompt como mensagem de utilizador.
    """
    metrics: LLMRunMetrics | None = None
    collected_chunks: list[str] = []
    try:
        # Normaliza mensagens vindas do browser (se existirem)
        if messages and isinstance(messages, list):
            msgs = []
            for m in messages:
                role = (m.get("role") or "user").lower()
                content = (m.get("content") or "").lstrip("\u0001")
                if content:
                    msgs.append({"role": role, "content": content})
            # se só vieram mensagens do assistente, garante última do user
            if (not msgs or msgs[-1]["role"] not in ("user", "system")) and prompt:
                msgs.append({"role": "user", "content": prompt.lstrip("\u0001")})
            if not msgs:
                raise ValueError("ask_llm_stream: histórico vazio.")
        else:
            # fallback: single-turn com prompt
            if not isinstance(prompt, str) or not prompt.strip():
                raise ValueError("ask_llm_stream: precisa de `prompt` ou `messages`.")
            msgs = [{"role": "user", "content": prompt.lstrip("\u0001")}]

        metrics_prompt_text = metrics_prompt
        if metrics_prompt_text is None:
            if messages and isinstance(messages, list):
                metrics_prompt_text = _format_messages_for_metrics(msgs)
            else:
                metrics_prompt_text = prompt or ""

        extra = dict(metrics_extra or {})
        metrics_cm = (
            LLMRunMetrics(
                model=model,
                prompt_text=metrics_prompt_text,
                service=metrics_service,
                operation=metrics_operation,
                extra=extra,
            )
            if metrics_service and metrics_operation
            else nullcontext()
        )

        with metrics_cm as metrics_ctx:
            metrics = metrics_ctx if isinstance(metrics_ctx, LLMRunMetrics) else None
            collected_chunks = []
            try:
                # Streaming com Ollama
                stream = ollama.chat(
                    model=model,
                    messages=msgs,
                    stream=True,
                    think=False
                )

                for chunk in stream:
                    # Cada chunk pode vir como {"message": {"content": "..."}}
                    # ou (alguns modelos) {"response": "..."}
                    content = (chunk.get("message") or {}).get("content") or chunk.get("response")
                    if content:
                        collected_chunks.append(content)
                        yield content
                    if chunk.get("done"):
                        # O chunk final traz os contadores reais do Ollama
                        # (eval_count, eval_duration, ...) — métricas exatas.
                        if metrics:
                            metrics.set_ollama_stats(chunk)
                        break

            except Exception as e:
                print(f"[ERROR] ask_llm_stream: {e}")
                error_text = f"\n❌ Erro ao contactar o LLM: {e}\n"
                collected_chunks.append(error_text)
                if metrics:
                    cleaned = delete_think("".join(collected_chunks))
                    metrics.set_response_text(cleaned)
                    metrics.mark_success(False, str(e))
                yield error_text
                return

            if metrics:
                cleaned = delete_think("".join(collected_chunks))
                metrics.set_response_text(cleaned)
                metrics.mark_success(True)

    except Exception as e:
        print(f"[ERROR] ask_llm_stream: {e}")
        error_text = f"\n❌ Erro ao contactar o LLM: {e}\n"
        collected_chunks.append(error_text)
        if metrics:
            cleaned = delete_think("".join(collected_chunks))
            metrics.set_response_text(cleaned)
            metrics.mark_success(False, str(e))
        yield error_text
        return

# ===== Reformulação =====
def reformulate_for_es(question: str) -> str:
    prompt = f"""
Reformula a pergunta para uma query Elasticsearch em JSON válido, SEM comentários ou texto fora do JSON.
Regras:
- Se a pergunta incluir vários valores para um campo, usar "terms" (plural) em vez de "term".
- Colocar filtros temporais (intervalos de datas) **sempre dentro de "range"**, nunca diretamente como chave.
  Exemplo correto:
  {{ "range": {{ "@timestamp": {{ "gte": "...", "lte": "..." }} }} }}
- Colocar filtros temporais dentro de "filter" e não "must".
- Devolver apenas JSON válido, nada mais.
- Se a pergunta for muito vaga e não houver dados suficientes para gerar a query, devolver apenas: null

Campos comuns que podes usar: 
- "hour_of_day" (range)
- "@timestamp" (range)
- "event.code"
- "winlog.event_id"
- "user.name"
- "access_mask"
- "log.level"
- "log_name"

Hoje é {datetime.utcnow().isoformat()}Z.

Pergunta original:
{question}

Resposta (apenas JSON ou null):
"""
    try:
        text = ask_llm(prompt, LLM_MODEL_LIGHT).strip()
        text = strip_json_markdown(text)

        if text.lower() == "null":
            return "null"

        try:
            parsed = json.loads(text)
        except Exception:
            print(f"[WARN] [Reformulação] Resposta não era JSON: {text}...")
            return "null"

        if isinstance(parsed, list):
            return json.dumps(build_es_query_from_events(parsed))

        if isinstance(parsed, dict):
            return json.dumps(parsed)  # respeitar query já válida

        print(f"[WARN] [Reformulação] Tipo inesperado: {type(parsed)}")
        return "null"

    except Exception as e:
        print(f"[ERROR] [Reformulação] {e}")
        return "null"


# ===== Elasticsearch =====

FIELDS_MIN = [
    "@timestamp",
    "event.kind","event.category","event.type","event.outcome","event.code",
    "event.module","event.dataset",
    "host.name",
    "user.name",
    "process.pid","process.name",
    "winlog.channel","winlog.provider_name","winlog.record_id",
]

FIELDS_SECURITY = [
    "winlog.event_data.LogonType",
    "winlog.event_data.SubjectUserName",
    "winlog.event_data.TargetUserName",
    "winlog.event_data.LogonId",
    "winlog.event_data.IpAddress","winlog.event_data.IpPort",
    "winlog.event_data.ProcessId","winlog.event_data.ProcessName",
]

def es_search(query_text: str, time_from: str | None = None, time_to: str | None = None,
              size: int = 20, include_security: bool = False, include_message: bool = False):
    import json
    wanted = FIELDS_MIN + (FIELDS_SECURITY if include_security else []) + (["message"] if include_message else [])
    excludes = ["event.original"]  # XML bruto

    try:
        body = json.loads(query_text)
    except json.JSONDecodeError:
        must = [{"match": {"message": {"query": query_text}}}]
        filters = []
        if time_from or time_to:
            r = {}
            if time_from: r["gte"] = time_from
            if time_to:   r["lte"] = time_to
            filters.append({"range": {"@timestamp": r}})
        body = {"query": {"bool": {"must": must, "filter": filters}}, "size": size}

    # Limita campos devolvidos e filtra metadados do payload
    res = es.search(
        index=DEFAULT_INDEX_NAME,
        body=body,
        _source=wanted,
        _source_excludes=excludes,
        filter_path=["hits.hits._index","hits.hits._id","hits.hits._source"]
    )
    hits = (res.get("hits", {}) or {}).get("hits", [])  # já filtrado
    return [{**h["_source"], "_id": h["_id"], "_index": h["_index"]} for h in hits]

# ===== Chroma =====
def chroma_search(query, top_k=5):
    print(f"[INFO] [Chroma] Iniciando pesquisa para: {query}")
    
    chroma = get_chroma_client()
    if chroma is None:
        print("[WARNING] ChromaDB no disponible. Devolviendo lista vacía.")
        return []
    
    try:
        query_embedding = embed_fn([query])[0]
        results = chroma.get_or_create_collection("policies").query(
            query_embeddings=[query_embedding], n_results=top_k
        )
        documents = results.get("documents")[0] or []
        metadatas = results.get("metadatas")[0] or results.get("metas")[0] or []
        distances = results.get("distances")[0] or []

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
    except Exception as e:
        print(f"[ERROR] Error en búsqueda Chroma: {e}")
        return []



# ===== Prompt =====
def build_final_prompt(context_blocks: list[str], question: str, num_objects: int = None) -> str:
    context = "\n\n---\n\n".join(context_blocks)
        #################################
    # Diretoria onde este ficheiro .py está
    base_dir = Path(__file__).resolve().parent
    print(f"[DEBUG] Diretoria base para log.txt: {base_dir}")
    log_file = base_dir / "log.txt"
    print(f"[DEBUG] Caminho completo do log.txt: {log_file}")
    if log_file.exists():
        with open(log_file, "r", encoding="utf-8") as f:
            log_content = f.read()
            try:
                log_array = json.loads(log_content)
                if isinstance(log_array, list) and num_objects is not None:
                    log_array = log_array[:num_objects]
                context = json.dumps(log_array, indent=2)
                print(f"[DEBUG] Log.txt convertido em JSON com {len(log_array)} objetos.")
            except:
                context = log_content
                
            print("[DEBUG] Usando log.txt como contexto (desenvolvimento)")
        print("[DEBUG] Contexto do log.txt:")
        
    else:
        print("[DEBUG] Nenhum log.txt encontrado, contexto padrão usado.")
    #################################
    return f"""Contexto (logs e políticas relevantes, tens de responder baseando-te nas políticas fornecidas, as políticas estão depois dos logs):
{context}

Tarefa:
Responde de forma técnica e sucinta, como perito em Windows Event Logs (segurança/auditoria).
Hoje é {datetime.utcnow().isoformat()}Z.

Pergunta original:
{question}

Resposta:"""

# ===== RAG (compat: não stream) =====
def query_hybrid_rag(
    question: str,
    time_from: str | None = None,
    time_to: str | None = None,
    max_es_logs: int | None = None,
    max_chroma_chunks: int | None = None,
) -> str:
    refined = reformulate_for_es(question)
    print(f"[INFO] Query reformulada: {refined!r}")
    if is_nullish_query(refined):
        print("[INFO] Pergunta demasiado vaga, não há pesquisa.")
        return "A pergunta é demasiado vaga para pesquisa. Especifica melhor (ex.: intervalo temporal, event_id, user.name)."

    es_limit, chroma_limit = get_context_limits(max_es_logs, max_chroma_chunks)
    ctx = prepare_rag_context(
        natural_question=question,
        refined_query=refined,
        es_limit=es_limit,
        chroma_limit=chroma_limit,
        time_from=time_from,
        time_to=time_to,
    )

    blocks = ctx["context_blocks"]
    if not blocks:
        return "Não encontrei contexto relevante no Elasticsearch nem no Chroma para responder."

    final_prompt = build_final_prompt(blocks[:12], question)
    extras = {
        "num_es_logs": len(ctx["es_blocks"]),
        "num_chroma_chunks": len(ctx["chroma_blocks"]),
        "elastic_logs_limit": es_limit,
        "chroma_chunks_limit": chroma_limit,
        "question_tokens": count_tokens(question, LLM_MODEL),
        "question_chars": len(question),
        "context_tokens": count_tokens(ctx["context_text"], LLM_MODEL),
        "context_chars": len(ctx["context_text"]),
    }

    response = ask_llm(
        final_prompt,
        LLM_MODEL,
        metrics_service="chat",
        metrics_operation="hybrid_rag",
        metrics_extra=extras,
    )
    return response

# ----- RAG (stream)
def query_hybrid_rag_stream(
    question: str,
    time_from: str | None = None,
    time_to: str | None = None,
    messages: list[dict] | None = None,   # histórico do browser
    model: str = LLM_MODEL,                # usa o teu default
    max_es_logs: int | None = None,
    max_chroma_chunks: int | None = None,
):
    """
    Constrói contexto via RAG (ES + Chroma), injeta como mensagem SYSTEM
    e envia para o LLM juntamente com o histórico do browser (messages).
    """
    # Pergunta efetiva a usar no RAG (se question vier vazio, tenta última do user)
    def _last_user_question(msgs):
        if not isinstance(msgs, list):
            return ""
        for m in reversed(msgs):
            if (m.get("role") or "").lower() == "user":
                txt = (m.get("content") or "").strip()
                if txt:
                    return txt
        return ""

    final_question = (question or "").strip() or _last_user_question(messages)
    if not final_question:
        yield "Pergunta vazia."
        return

    refined = reformulate_for_es(final_question)
    print(f"[INFO] Query reformulada (stream): {refined!r}")

    # if is_nullish_query(refined):
    #     yield "A pergunta é demasiado vaga para pesquisa. Especifica melhor (ex.: intervalo temporal, event_id, user.name)."
    #     return

    # ---- Elasticsearch ----
    es_limit, chroma_limit = get_context_limits(max_es_logs, max_chroma_chunks)
    ctx = prepare_rag_context(
        natural_question=final_question,
        refined_query=refined,
        es_limit=es_limit,
        chroma_limit=chroma_limit,
        time_from=time_from,
        time_to=time_to,
    )

    blocks = ctx["context_blocks"]
    if not blocks:
        print("[INFO] Nenhum contexto relevante encontrado.")
        #yield "Não encontrei contexto relevante no Elasticsearch nem no Chroma para responder."
        #return

    # ---- Mensagem SYSTEM com o contexto RAG ----
    context = ctx["context_text"]
    context = build_final_prompt(blocks[:12], final_question, num_objects=20)
    print(f"[DEBUG] Contexto final para o LLM (stream): {context[:500]}...")
    system_ctx = (
        "Contexto (logs e políticas relevantes):\n"
        f"{context}\n\n"
        "Instruções:\n"
        "- Responde de forma técnica e sucinta, como perito em Windows Event Logs (segurança/auditoria).\n"
        "- Usa apenas o contexto acima. Se faltar informação, diz explicitamente o que falta.\n"
        f"- Hoje é {datetime.utcnow().isoformat()}Z.\n"
    )

    # ---- Normaliza histórico do browser (mantém últimas N mensagens) ----
    N = 12
    norm_msgs = []
    if isinstance(messages, list):
        for m in messages[-N:]:
            role = (m.get("role") or "user").lower()
            content = (m.get("content") or "").lstrip("\u0001")
            if content:
                norm_msgs.append({"role": role, "content": content})

    # Garante que a última mensagem do histórico é a 'final_question' (do user)
    if not norm_msgs or norm_msgs[-1]["role"] != "user":
        norm_msgs.append({"role": "user", "content": final_question})

    # ---- Compose mensagens para o LLM (SYSTEM + histórico do browser) ----
    combined_messages = [{"role": "system", "content": system_ctx}] + norm_msgs

    metrics_extra = {
        "num_es_logs": len(ctx["es_blocks"]),
        "num_chroma_chunks": len(ctx["chroma_blocks"]),
        "elastic_logs_limit": es_limit,
        "chroma_chunks_limit": chroma_limit,
        "question_tokens": count_tokens(final_question, model),
        "question_chars": len(final_question),
        "context_tokens": count_tokens(context, model),
        "context_chars": len(context),
    }

    metrics_prompt = _format_messages_for_metrics(combined_messages)

    for piece in delete_think_stream(
        ask_llm_stream(
            prompt=None,  # usamos messages
            model=model,
            messages=combined_messages,
            metrics_service="chat",
            metrics_operation="hybrid_rag_stream",
            metrics_extra=metrics_extra,
            metrics_prompt=metrics_prompt,
        )
    ):
        yield piece


def query_rag_stream_w_tools(
    question: str,
    time_from: str | None = None,
    time_to: str | None = None,
    messages: list[dict] | None = None,   # histórico do browser
    model: str = LLM_MODEL,                # usa o teu default
    max_es_logs: int | None = None,
    max_chroma_chunks: int | None = None,
    hist_size: int = 12,
):
    """
    Versão com recurso a tools do ollama (base para MCP)
    Envia pergunta para o LLM com tools do Ollama.
    """
    
    # Pergunta efetiva a usar no RAG (se question vier vazio, tenta última do user)
    def _last_user_question(msgs):
        if not isinstance(msgs, list):
            return ""
        for m in reversed(msgs):
            if (m.get("role") or "").lower() == "user" or (m.get("role") or "").lower() == "tool":
                txt = (m.get("content") or "").strip()
                if txt:
                    return txt
        return ""

    def _es_log_search_tool(es_query: str, es_limit: int):
        """
        Ferramenta para pesquisa de logs no Elasticsearch.

        es_query: string
        es_limit: int (max resultados a devolver)

        es_query deve obedecer as seguintes regras:
        - Se a pergunta incluir vários valores para um campo, usar "terms" (plural) em vez de "term".
        - Colocar filtros temporais (intervalos de datas) **sempre dentro de "range"**, nunca diretamente como chave.
          Exemplo correto:
          { "range": { "@timestamp": { "gte": "...", "lte": "..." } } }
        - Colocar filtros temporais dentro de "filter" e não "must".
        - Devolver apenas JSON válido, nada mais.
        - Se a pergunta for muito vaga e não houver dados suficientes para gerar a query, devolver apenas: null

        Campos comuns que podes usar:
        - "hour_of_day" (range)
        - "@timestamp" (range)
        - "event.code"
        - "winlog.event_id"
        - "user.name"
        - "access_mask"
        - "log.level"
        - "log_name"
        """

        # Tentativa de corrigir um erro comum do LLM de nao envolver a query em {"query": {...}}
        if "query" not in es_query:
            es_query = f'{{"query": {es_query}}}'

        if es_limit > 0:
            es_docs = es_search(es_query, time_from=time_from, time_to=time_to, size=es_limit)
            es_blocks = [
                f"@timestamp={d.get('@timestamp')} event.code={_g(d,'event.code')} "
                f"winlog.event_id={_g(d,'winlog.event_id')} user.name={_g(d,'user.name')}\n{d.get('message','')}"
                for d in es_docs
            ]

        return es_blocks
    
    def _chroma_policy_search_tool(chroma_query: str, chroma_limit):
        """
        Ferramenta para pesquisa de políticas no Chroma.

        chroma_query: string (query otimizada para persquisa de políticas a uma base de dados do chromadb)
        chroma_limit: int (numero maximo resultados a devolver)
        """
        if chroma_limit > 0:
            chroma_pairs = chroma_search(chroma_query, top_k=chroma_limit)
            chroma_blocks = [f"[POLICY]\n{p['text']}" for p in chroma_pairs if p.get("text")]
        
        return chroma_blocks

    final_question = (question or "").strip() or _last_user_question(messages)
    # if not final_question:
    #     yield "Pergunta vazia."
    #     return


    norm_msgs = []
    if isinstance(messages, list):
        for m in messages[-hist_size:]:
            role = (m.get("role") or "user").lower()
            content = (m.get("content") or "").lstrip("\u0001")
            if content:
                norm_msgs.append({"role": role, "content": content})

    # Garante que a última mensagem do histórico é a 'final_question' (do user)
    if not norm_msgs or norm_msgs[-1]["role"] != "user":
        norm_msgs.append({"role": "user", "content": final_question})

    # Descricao detalhada das tools que o LLM pode usar, passada depois como argumento do ollama.chat() 
    available_tools = [
    {
        "type": "function",
        "function": {
            "name": "_es_log_search_tool",
            "description": (
                "Searches Elasticsearch logs using a JSON query and returns formatted results. "
                "Use this tool when the user asks to find or analyze system or security log events."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "es_query": {
                        "type": "string",
                        "description": 
                            "A valid elasticsearch query in JSON format that must follow these rules:"
                            " - If the user question includes multiple values for a field, use 'terms' (plural) instead of 'term'."
                            " - Place time filters (date ranges) **always inside 'range'**, never directly as a key."
                            " Correct example:"
                            " { 'range': { '@timestamp': { 'gte': '...', 'lte': '...' } } }"
                            " - Place time filters inside 'filter' and not 'must'."
                            " - Must be only valid JSON"
                            " - The JSON must be wrapped inside \"query\": { ... }"

                            " Common fields you can use:"
                            " - \"hour_of_day\" (range)"
                            "- \"@timestamp\" (range)"
                            "- \"event.code\""
                            "- \"winlog.event_id\""
                            "- \"user.name\""
                            "- \"access_mask\""
                            "- \"log.level\""
                            "- \"log_name\""
                    },
                    "es_limit": {
                        "type": "integer",
                        "description": "Maximum number of log results to return."
                    },
                },
                "required": ["es_query", "es_limit"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "_chroma_policy_search_tool",
            "description": (
                "Searches policy documents in a Chroma database and returns relevant policy texts. "
                "Use this when the user asks about internal policies, rules, or compliance documents."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "chroma_query": {
                        "type": "string",
                        "description": "A natural-language or optimized query for searching policy content in ChromaDB."
                    },
                    "chroma_limit": {
                        "type": "integer",
                        "description": "Maximum number of policy results to return."
                    },
                },
                "required": ["chroma_query", "chroma_limit"],
            },
        },
    },
]

    system_ctx = (
        "Instruções:\n"
        "- Responde de forma técnica e sucinta, como perito em Windows Event Logs (segurança/auditoria).\n"
        "- Usa apenas o contexto acima. Se faltar informação, diz explicitamente o que falta.\n"
        f"- Hoje é {datetime.utcnow().isoformat()}Z.\n"
    )

    # ---- Compose mensagens para o LLM (SYSTEM + histórico do browser) ----
    combined_messages = [{"role": "system", "content": system_ctx}] + norm_msgs

    # E feita a pergunta inicial, apresentando as tools disponiveis
    stream = ollama.chat(
        model=model,
        messages=combined_messages,
        stream=True,
        think=False,
        tools=available_tools,
    )

    # Percorre-se a stream inicial e sao invocadas as tools conforme chamadas
    collected_chunks = []
    for chunk in stream:
        if chunk.message.tool_calls:
            for tool_call in chunk.message.tool_calls:
                # Extracao de nome e argumentos da tool que se pretende chamar
                tool_name = tool_call.function.name
                tool_args = tool_call.function.arguments

                # Chamada a tool e adicionada a resposta ao contexto
                func_res = eval(f"{tool_name}(**{tool_args})")
                combined_messages.append({"role": "tool", "name": tool_name, "content": str(func_res)})

        content = (chunk.get("message") or {}).get("content") or chunk.get("response")
        if content:
            collected_chunks.append(content)
            yield content
        if chunk.get("done"):
            break

    # Segunda stream, agora com o contexto das tools
    stream = ollama.chat(
        model=model,
        messages=combined_messages,
        stream=True,
        think=False
    )

    for chunk in stream:
        content = (chunk.get("message") or {}).get("content") or chunk.get("response")
        if content:
            collected_chunks.append(content)
            yield content
        if chunk.get("done"):
            break

CHAT_MCP_SYSTEM_PROMPT = """És um assistente SOC especialista em Windows Event Logs / Sysmon (segurança e auditoria). Escreves SEMPRE em português de Portugal, de forma técnica e sucinta.

# FERRAMENTAS (decide TU se precisas delas)
- Perguntas conceptuais ou sobre a conversa → responde diretamente, SEM ferramentas.
- Perguntas sobre eventos, utilizadores, máquinas, processos ou IPs concretos → usa es_log_search_tool.
- Perguntas sobre políticas internas, regras ou compliance → usa chroma_policy_search_tool.

# COMO PESQUISAR LOGS (es_log_search_tool)
- Usa APENAS os filtros simples (user, host, process, dest_ip, event_id, time_from/time_to). NUNCA escrevas Elasticsearch DSL.
- Usa só os filtros necessários; se vier vazio, alarga a janela temporal ou remove um filtro (no máximo UMA reformulação).
- Os resultados vêm em linhas compactas (timestamp | EventID | User | Host | detalhes) — cita-os tal como aparecem.

# RESPOSTA
- Baseia-te apenas na evidência recolhida e no histórico; se faltar informação, diz explicitamente o que falta.
- Copia caminhos, processos, IPs e comandos EXATAMENTE como aparecem nos resultados."""


async def query_rag_with_mcp_tools(
    question: str,
    time_from: str | None = None,
    time_to: str | None = None,
    messages: list[dict] | None = None,   # histórico do browser
    model: str = CHAT_LLM_MODEL,
    max_es_logs: int | None = None,
    max_chroma_chunks: int | None = None,
    hist_size: int = 12,
    mcp_session: MCPClientSession = None,
    max_rounds: int = CHAT_MAX_ROUNDS,
):
    """
    Chat agentico com tools MCP (mesma filosofia do soc_investigator):
      - loop multi-ronda em que o MODELO decide se pesquisa e o quê;
      - resultados de ferramentas compactados antes de entrar no histórico (D4);
      - orçamento de contexto explícito para evitar truncagem silenciosa (D3).
    Os logs devolvidos pelo mcp_server já vêm no formato de linha compacta
    (o mesmo do prompt de investigação), mantendo o prompt eficiente.
    """

    # Pergunta efetiva (se question vier vazio, tenta última do user)
    def _last_user_question(msgs):
        if not isinstance(msgs, list):
            return ""
        for m in reversed(msgs):
            if (m.get("role") or "").lower() in ("user", "tool"):
                txt = (m.get("content") or "").strip()
                if txt:
                    return txt
        return ""

    final_question = (question or "").strip() or _last_user_question(messages)

    norm_msgs = []
    if isinstance(messages, list):
        for m in messages[-hist_size:]:
            role = (m.get("role") or "user").lower()
            content = (m.get("content") or "").lstrip("")
            if content:
                norm_msgs.append({"role": role, "content": content})

    # Garante que a última mensagem do histórico é a 'final_question' (do user)
    if not norm_msgs or norm_msgs[-1]["role"] != "user":
        norm_msgs.append({"role": "user", "content": final_question})

    system_ctx = CHAT_MCP_SYSTEM_PROMPT + f"\n\nHoje é {datetime.utcnow().isoformat()}Z."
    combined_messages = [{"role": "system", "content": system_ctx}] + norm_msgs

    # ---- Descoberta das ferramentas MCP disponíveis ----
    olama_tools = []
    overhead_tokens = 0
    if mcp_session is not None:
        mcp_tools = await mcp_session.list_tools()
        print(f"[INFO] [MCP SERVER] Available tools: {[t.name for t in mcp_tools.tools]}")
        olama_tools = [_mcp_tool_to_ollama(t) for t in mcp_tools.tools]
        overhead_tokens = int(len(json.dumps(olama_tools, default=str)) / CHARS_PER_TOKEN)

    opcoes = {"num_ctx": CHAT_NUM_CTX}
    limite_tokens = int(CHAT_NUM_CTX * CHAT_CTX_BUDGET_RATIO)
    ferramentas_usadas: list[str] = []
    metrics_prompt = _format_messages_for_metrics(combined_messages)

    with LLMRunMetrics(
        model=model,
        prompt_text=metrics_prompt,
        service="chat",
        operation="mcp_agentic",
        extra={"num_tools": len(olama_tools)},
    ) as metrics:
        for ronda in range(1, max_rounds + 1):
            estimados = _estimar_tokens(combined_messages, overhead_tokens)
            if estimados > limite_tokens:
                print(
                    f"[CHAT][CTX] Orçamento atingido (~{estimados} ≥ {limite_tokens} "
                    f"de {CHAT_NUM_CTX} tokens). A forçar resposta final.",
                    flush=True,
                )
                break

            print(
                f"[CHAT][Ronda {ronda}/{max_rounds}] {model} (~{estimados} tokens)...",
                flush=True,
            )
            response = ollama.chat(
                model=model,
                messages=combined_messages,
                stream=False,
                think=False,
                tools=olama_tools if mcp_session is not None else None,
                options=opcoes,
            )

            tool_calls = getattr(response.message, "tool_calls", None)
            if not tool_calls:
                answer = delete_think(response.message.content or "")
                metrics.set_response_text(answer)
                metrics.extra["rounds"] = ronda
                metrics.extra["tools_called"] = ",".join(ferramentas_usadas)
                return answer

            combined_messages.append(response.message)
            print(
                f"[CHAT] Pesquisas pedidas pelo modelo: "
                f"{[tc.function.name for tc in tool_calls]}",
                flush=True,
            )

            for tool_call in tool_calls:
                tool_name = tool_call.function.name
                tool_args = tool_call.function.arguments or {}
                ferramentas_usadas.append(tool_name)
                print(
                    f"[CHAT]  → {tool_name}"
                    f"({json.dumps(tool_args, ensure_ascii=False, default=str)[:200]})",
                    flush=True,
                )
                try:
                    func_res = await mcp_session.call_tool(tool_name, tool_args)
                    result = " ".join(
                        f.text
                        for f in func_res.content
                        if isinstance(f, mcp.types.TextContent)
                    ).strip()
                except Exception as tool_err:
                    result = f"(erro na ferramenta: {tool_err})"
                    print(f"[CHAT][WARN] Falha em {tool_name}: {tool_err}", flush=True)

                # Compactação (D4): resultados volumosos não entram crus no histórico
                result = compactar_resultado_ferramenta(result)
                print(
                    f"[CHAT]  ← {result[:200]}{'...' if len(result) > 200 else ''}",
                    flush=True,
                )
                combined_messages.append(
                    {"role": "tool", "name": tool_name, "content": result}
                )

        # Máximo de rondas ou orçamento atingido — força resposta final sem tools
        combined_messages.append(
            {
                "role": "user",
                "content": (
                    "Responde AGORA à pergunta do utilizador com base na evidência "
                    "já recolhida. Não chames mais ferramentas."
                ),
            }
        )
        response = ollama.chat(
            model=model,
            messages=combined_messages,
            stream=False,
            think=False,
            options=opcoes,
        )
        answer = delete_think(response.message.content or "")
        if not answer.strip():
            # fallback: devolve os resultados das tools ao utilizador
            answer = "Resultados das pesquisas:\n" + "\n----\n".join(
                f'{m["name"]}:\n{m["content"]}'
                for m in combined_messages
                if isinstance(m, dict) and m.get("role") == "tool"
            )
        metrics.set_response_text(answer)
        metrics.extra["rounds"] = max_rounds
        metrics.extra["tools_called"] = ",".join(ferramentas_usadas)
        return answer


def mcp_to_ollama(mcp_tool: MCPTool):
    """
    Convert an MCP tool into an Ollama tool.
    """

    tool = {
        "name": mcp_tool.name,
        "description": mcp_tool.description,
        "parameters": mcp_tool.inputSchema,
    }

    return {"type": "function", "function": tool}
