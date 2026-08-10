# /controllers/rag_controller.py
from datetime import datetime
from contextlib import nullcontext
import os
import re
import json
import asyncio
from ollama import Client
from dotenv import load_dotenv

from app.utils.metrics import LLMRunMetrics

import mcp
from mcp import ClientSession as MCPClientSession
from mcp.client.streamable_http import streamablehttp_client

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

LLM_URL = os.environ.get("LLM_URL", "http://localhost:11434")
LLM_MODEL = os.environ.get("LLM_MODEL", "deepseek-r1")
LLM_MODEL_LIGHT = os.environ.get("LLM_MODEL_LIGHT", "deepseek-coder-v2")
DEFAULT_INDEX_NAME = os.environ.get("ELASTICSEARCH_INDEX", os.environ.get("LMD_INDEX_NAME", "lmd-windows-logs-raw"))

# --- Chat agentico com MCP (mesma filosofia do soc_investigator) ---
CHAT_LLM_MODEL = os.environ.get("CHAT_LLM_MODEL", "qwen2.5:32b")
CHAT_MAX_ROUNDS = int(os.environ.get("CHAT_MAX_ROUNDS", "4"))
CHAT_NUM_CTX = int(os.environ.get("CHAT_NUM_CTX", "16384"))
CHAT_CTX_BUDGET_RATIO = float(os.environ.get("CHAT_CTX_BUDGET_RATIO", "0.80"))
CHAT_MCP_URL = os.environ.get("MCP_URL", "http://localhost:9400/mcp")

ollama = Client(
  host=LLM_URL,
  headers={'x-some-header': 'some-value'}
)


# ===== Metrics helpers =====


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
                    stream=True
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


# ===== Elasticsearch =====


# ----- RAG (stream)


CHAT_MCP_SYSTEM_PROMPT = """És um assistente SOC especialista em Windows Event Logs / Sysmon (segurança e auditoria). Escreves SEMPRE em português de Portugal, de forma técnica e sucinta.

# FERRAMENTAS (regra obrigatória)
- Perguntas sobre políticas internas, regras, normas ou compliance — INCLUINDO pedidos de resumo
  ("resume as políticas", "quais as regras", "que políticas existem") → usa SEMPRE
  chroma_policy_search_tool, mesmo que aches que já sabes a resposta.
- Perguntas sobre eventos, logs, anomalias, utilizadores, máquinas, processos, IPs ou horas
  concretas → usa SEMPRE es_log_search_tool.
- NUNCA respondas a perguntas factuais (sobre políticas ou sobre logs) a partir da tua memória
  nem de respostas anteriores da conversa — pesquisa SEMPRE para obter evidência fresca.
- Só respondes SEM ferramentas a perguntas puramente conceptuais/definições
  (ex.: "o que é movimento lateral?", "explica o que é o EventID 8").

# COMO PESQUISAR
- Políticas (chroma_policy_search_tool): query em linguagem natural que capte o tema
  (ex.: "todas as políticas de segurança", "acesso remoto e movimento lateral", "credenciais/LSASS").
- Logs (es_log_search_tool): usa APENAS filtros simples (user, host, process, dest_ip, event_id,
  time_from/time_to). NUNCA escrevas Elasticsearch DSL. Se vier vazio, alarga a janela temporal ou
  remove um filtro (no máximo UMA reformulação). Os resultados vêm em linhas compactas
  (timestamp | EventID | User | Host | detalhes) — cita-os tal como aparecem.

# RESPOSTA
- Baseia-te APENAS na evidência recolhida pelas ferramentas; se faltar informação, diz explicitamente o que falta.
- Copia caminhos, processos, IPs e comandos EXATAMENTE como aparecem nos resultados."""


# ===== Chat agentico MCP em STREAMING (thinking + resposta) =====

async def _mcp_gather_context(final_question, norm_msgs, model, max_rounds, emit=None):
    """Fase agentica: o próprio modelo decide e executa ferramentas MCP
    (es_log_search_tool / chroma_policy_search_tool). NÃO usa reformulação por
    LLM_MODEL_LIGHT — dispensa o modelo leve. Devolve (combined_messages, tools_usadas)
    já com os resultados das ferramentas prontos para a síntese final em stream.

    `emit(token)` (opcional) é chamado quando uma ferramenta vai ser acedida, para o
    frontend mostrar em tempo real o passo ("A aceder à base do Elasticsearch", etc.).
    Se a sessão MCP falhar, devolve só system+histórico (resposta degradada, sem tools).
    """
    system_ctx = CHAT_MCP_SYSTEM_PROMPT + f"\n\nHoje é {datetime.utcnow().isoformat()}Z."
    combined_messages = [{"role": "system", "content": system_ctx}] + norm_msgs
    ferramentas_usadas: list[str] = []

    try:
        async with streamablehttp_client(CHAT_MCP_URL) as (read_stream, write_stream, _):
            async with MCPClientSession(read_stream, write_stream) as session:
                await session.initialize()
                mcp_tools = await session.list_tools()
                print(f"[CHAT][MCP] Ferramentas: {[t.name for t in mcp_tools.tools]}", flush=True)
                olama_tools = [_mcp_tool_to_ollama(t) for t in mcp_tools.tools]
                overhead_tokens = int(len(json.dumps(olama_tools, default=str)) / CHARS_PER_TOKEN)

                opcoes = {"num_ctx": CHAT_NUM_CTX}
                limite_tokens = int(CHAT_NUM_CTX * CHAT_CTX_BUDGET_RATIO)

                for ronda in range(1, max_rounds + 1):
                    if _estimar_tokens(combined_messages, overhead_tokens) > limite_tokens:
                        print(f"[CHAT][MCP] Orçamento de contexto atingido na ronda {ronda}.", flush=True)
                        break

                    response = ollama.chat(
                        model=model,
                        messages=combined_messages,
                        stream=False,
                        think=False,
                        tools=olama_tools,
                        options=opcoes,
                    )
                    tool_calls = getattr(response.message, "tool_calls", None)
                    if not tool_calls:
                        # Modelo já não quer ferramentas → a síntese final trata da resposta.
                        break

                    combined_messages.append(response.message)
                    print(
                        f"[CHAT][MCP] Ronda {ronda}: pesquisas {[tc.function.name for tc in tool_calls]}",
                        flush=True,
                    )
                    for tool_call in tool_calls:
                        tool_name = tool_call.function.name
                        tool_args = tool_call.function.arguments or {}
                        ferramentas_usadas.append(tool_name)
                        if emit:
                            emit(f"[[MCP_TOOL::{tool_name}]]")
                        try:
                            func_res = await session.call_tool(tool_name, tool_args)
                            result = " ".join(
                                f.text for f in func_res.content
                                if isinstance(f, mcp.types.TextContent)
                            ).strip()
                        except Exception as tool_err:
                            result = f"(erro na ferramenta: {tool_err})"
                            print(f"[CHAT][MCP][WARN] Falha em {tool_name}: {tool_err}", flush=True)
                        result = compactar_resultado_ferramenta(result)
                        combined_messages.append({"role": "tool", "name": tool_name, "content": result})
    except Exception as mcp_err:
        print(f"[CHAT][MCP] Sessão MCP indisponível, sigo sem ferramentas: {mcp_err}", flush=True)

    return combined_messages, ferramentas_usadas


def query_rag_with_mcp_tools_stream(
    question: str,
    time_from: str | None = None,   # mantidos por compat de assinatura
    time_to: str | None = None,
    messages: list[dict] | None = None,
    model: str = CHAT_LLM_MODEL,
    max_es_logs: int | None = None,
    max_chroma_chunks: int | None = None,
    hist_size: int = 12,
    max_rounds: int = CHAT_MAX_ROUNDS,
):
    """Chat agentico MCP com STREAMING para a web:
      1) fase agentica (o modelo pivota via ferramentas MCP) — silenciosa, durante os 3 pontos;
      2) síntese final em stream, com o raciocínio do Ollama (campo `message.thinking`)
         embrulhado em <think>...</think> para o frontend mostrar a caixa "Processo de Pensamento",
         seguido da resposta em markdown.
    Dispensa o LLM_MODEL_LIGHT: é o próprio modelo que decide as pesquisas.
    """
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
    if not final_question:
        yield "Pergunta vazia."
        return

    norm_msgs = []
    if isinstance(messages, list):
        for m in messages[-hist_size:]:
            role = (m.get("role") or "user").lower()
            content = (m.get("content") or "").lstrip("")
            if content:
                norm_msgs.append({"role": role, "content": content})
    if not norm_msgs or norm_msgs[-1]["role"] != "user":
        norm_msgs.append({"role": "user", "content": final_question})

    import threading
    import queue as _queue

    # A fase agentica é async (MCP) e a síntese final é sync (stream do Ollama). Para poder
    # emitir estados ("A aceder ao Elasticsearch…") DURANTE a recolha, corremos tudo num
    # thread com o seu próprio event loop e enviamos os pedaços por uma fila thread-safe;
    # este gerador (síncrono, para o Flask) drena a fila e faz yield.
    fila = _queue.Queue()
    SENTINELA = object()

    def _worker():
        async def _run():
            try:
                combined_messages, ferramentas = await _mcp_gather_context(
                    final_question, norm_msgs, model, max_rounds, emit=fila.put
                )

                # Síntese final: não passamos `tools=` (o modelo não pode chamar mais
                # ferramentas), por isso NÃO injetamos nenhuma instrução "responde agora"
                # — isso poluía o raciocínio (o modelo confundia-a com a pergunta do
                # utilizador). Sintetiza diretamente sobre o histórico + resultados das tools.
                combined_messages = list(combined_messages)

                opcoes = {"num_ctx": CHAT_NUM_CTX}
                metrics_prompt = _format_messages_for_metrics(combined_messages)
                with LLMRunMetrics(
                    model=model,
                    prompt_text=metrics_prompt,
                    service="chat",
                    operation="mcp_agentic_stream",
                    extra={"tools_called": ",".join(ferramentas)},
                ) as metrics:
                    answer_parts = []
                    think_open = False
                    think_closed = False
                    try:
                        stream = ollama.chat(
                            model=model,
                            messages=combined_messages,
                            stream=True,
                            think=True,
                            options=opcoes,
                        )
                        for chunk in stream:
                            msg = chunk.get("message") or {}
                            thinking = msg.get("thinking")
                            content = msg.get("content")

                            if thinking:
                                if not think_open:
                                    think_open = True
                                    fila.put("<think>")
                                fila.put(thinking)

                            if content:
                                if think_open and not think_closed:
                                    think_closed = True
                                    fila.put("</think>\n\n")
                                answer_parts.append(content)
                                fila.put(content)

                            if chunk.get("done"):
                                if metrics:
                                    metrics.set_ollama_stats(chunk)
                                break

                        if think_open and not think_closed:
                            fila.put("</think>\n\n")

                        if metrics:
                            metrics.set_response_text("".join(answer_parts))
                            metrics.extra["tools_called"] = ",".join(ferramentas)
                            metrics.mark_success(True)
                    except Exception as stream_err:
                        print(f"[ERROR] mcp stream: {stream_err}", flush=True)
                        if metrics:
                            metrics.set_response_text(f"erro: {stream_err}")
                            metrics.mark_success(False, str(stream_err))
                        fila.put(f"\n❌ Erro ao contactar o LLM: {stream_err}\n")
            except Exception as run_err:
                print(f"[ERROR] worker MCP stream: {run_err}", flush=True)
                fila.put(f"\n❌ Erro no chat MCP: {run_err}\n")
            finally:
                fila.put(SENTINELA)

        asyncio.run(_run())

    threading.Thread(target=_worker, daemon=True).start()

    while True:
        item = fila.get()
        if item is SENTINELA:
            break
        yield item
