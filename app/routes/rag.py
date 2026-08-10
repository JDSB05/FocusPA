from flask import Blueprint, request, Response, stream_with_context, jsonify
from flask_login import login_required
import time

from app.controllers.rag_controller import query_rag_with_mcp_tools_stream

rag_bp = Blueprint("rag", __name__)


# ===== Chat RAG: MCP agentico em streaming (thinking + resposta) =====

@rag_bp.route("/rag", methods=["POST"])
@login_required
def rag_query():
    data = request.get_json(silent=True) or {}
    question = (data.get("question") or "").strip()
    messages = data.get("messages") or []  # histórico vindo do browser (lista de {role, content})
    max_es_logs = data.get("max_es_logs")
    max_chroma_chunks = data.get("max_chroma_chunks")

    if not question and not (isinstance(messages, list) and len(messages) > 0):
        return jsonify({"error": "Missing 'question' or 'messages'"}), 400

    def generate():
        start_time = time.time()
        try:
            for chunk in query_rag_with_mcp_tools_stream(
                question=question,
                messages=messages,
                max_es_logs=max_es_logs,
                max_chroma_chunks=max_chroma_chunks,
            ):
                yield chunk
        except Exception as e:
            yield f"\n\n[erro] {e}\n"
        finally:
            duration = time.time() - start_time
            print(f"[INFO] [LLM] Tempo de resposta (stream MCP): {duration:.2f} segundos")

    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Content-Type": "text/plain; charset=utf-8",
    }
    return Response(stream_with_context(generate()), headers=headers)
