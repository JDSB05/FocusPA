"""
Controller para visualizar logs do Sysmon (LMD) no Elasticsearch e
criar anomalias manualmente a partir desses logs.
"""
import json
from flask import render_template, request, jsonify, flash
from elasticsearch import helpers
from flask_login import current_user
from app.services.elastic import es
from ..extensions import db
from ..model import Anomaly
from ..services.policy_linker import link_anomaly_to_policy_chunks
from ..utils.pagination import paginate


def es_search_paginated(index="lmd-windows-logs-raw", query=None, time_from=None, time_to=None, page_size=1000, page=1):
    """
    Busca logs no Elasticsearch com paginação (sem limite de 10k).
    """
    if query is None:
        query = {"match_all": {}}

    body = {"query": query}

    # filtros temporais opcionais
    if time_from or time_to:
        range_filter = {"range": {"@timestamp": {}}}
        if time_from:
            range_filter["range"]["@timestamp"]["gte"] = time_from
        if time_to:
            range_filter["range"]["@timestamp"]["lte"] = time_to
        body.setdefault("query", {}).setdefault("bool", {}).setdefault("filter", []).append(range_filter)

    # --- DEBUG: IMPRIMIR A QUERY EXATA ---
    print(f"\n" + "="*50)
    print(f"[ELASTIC DEBUG] Executando query no índice: '{index}'")
    print(f"[ELASTIC DEBUG] Payload JSON a enviar:")
    print(json.dumps(body, indent=2))
    print("="*50 + "\n")

    # calcular offsets
    start = (page - 1) * page_size
    end = start + page_size

    results = []
    total = 0
    
    try:
        for i, hit in enumerate(
            helpers.scan(client=es, index=index, query=body, size=page_size, scroll="2m"),
            start=0
        ):
            if i >= start and i < end:
                results.append(hit["_source"] | {"_id": hit["_id"], "_index": hit["_index"]})
            total += 1
            if i >= end:
                break
                
        print(f"[ELASTIC DEBUG] Sucesso! A base de dados devolveu {total} logs para esta pesquisa.")
        
    except Exception as e:
        # Interceta erros de mapeamento (ex: campo não existe) que podiam estar silenciados
        print(f"\n[ELASTIC FATAL ERROR] A query falhou estruturalmente: {e}\n")

    return results, total


def list_logs():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 50, type=int)

    # Captura os parâmetros e usa .strip() para limpar espaços acidentais
    user = request.args.get("user", "").strip()
    computer = request.args.get("computer", "").strip()
    event_id = request.args.get("event_id", "").strip()
    q_text = request.args.get("q", "").strip()
    time_from = request.args.get("from", "").strip()
    time_to = request.args.get("to", "").strip()

    # --- DEBUG: VERIFICAR SE O HTML ESTÁ A ENVIAR BEM OS DADOS ---
    print(f"[ROUTE DEBUG] /logs-view invocada.")
    print(f"[ROUTE DEBUG] Parâmetros extraídos da barra de pesquisa -> user: '{user}', computer: '{computer}', event_id: '{event_id}', q_text: '{q_text}'")

    filters = []
    
    if user:
        filters.append({"wildcard": {"User.keyword": f"*{user}*"}})
    
    if computer:
        filters.append({"wildcard": {"Computer.keyword": f"*{computer}*"}})
        
    if event_id:
        filters.append({"term": {"EventID.keyword": event_id}})
        
    if q_text:
        filters.append({
            "query_string": {
                "query": f"*{q_text}*",
                "fields": ["CommandLine", "TargetObject", "TargetFilename", "Image"]
            }
        })
        
    if time_from or time_to:
        range_filter = {"range": {"@timestamp": {}}}
        if time_from:
            range_filter["range"]["@timestamp"]["gte"] = time_from
        if time_to:
            range_filter["range"]["@timestamp"]["lte"] = time_to
        filters.append(range_filter)

    # --- CORREÇÃO: Remover a barreira de página vazia ---
    if not filters:
        print("[ROUTE DEBUG] Nenhum filtro ativo. A puxar a lista global de logs (match_all).")
        query = {"match_all": {}}
    else:
        query = {"bool": {"must": filters}}

    logs, total = es_search_paginated(
        index="lmd-windows-logs-raw", 
        query=query,
        page_size=per_page,
        page=page
    )

    _, pagination, start_page, end_page, args = paginate(logs, page=page, per_page=per_page, total=total)

    return render_template(
        "pages/logs.html",
        logs=logs,
        pagination=pagination,
        start_page=start_page,
        end_page=end_page,
        args=args
    )


def create_anomaly_from_log():
    """
    Cria anomalia a partir de log selecionado (POST JSON: {index, id, severity})
    """
    data = request.get_json(force=True)
    index = data.get("index")
    doc_id = data.get("id")
    severity = data.get("severity", "low")

    if not index or not doc_id:
        return jsonify({"error": "Faltam parâmetros index/id"}), 400

    try:
        doc = es.get(index=index, id=doc_id)
        src = doc.get("_source", {})

        from .anomaly_controller import extract_log_metadata
        extracted_user, extracted_event_code = extract_log_metadata(src)

        event_code = extracted_event_code or src.get("EventID", "-")
        computer = src.get("Computer", "-")
        
        detalhe = src.get("CommandLine") or src.get("TargetObject") or src.get("TargetFilename") or src.get("Image") or "Sem detalhe visível"

        description_raw = f"[ES:{index}/{doc_id}] Host: {computer} | EventID: {event_code} | Detalhe: {detalhe}"
        safe_description = description_raw[:250] + "..." if len(description_raw) > 250 else description_raw

        anomaly = Anomaly(
            source=current_user.username,
            description=safe_description,
            severity=severity,
            log_id=doc_id,
            user=extracted_user,
            event_code=extracted_event_code
        )
        db.session.add(anomaly)
        db.session.commit()

        try:
            link_anomaly_to_policy_chunks(anomaly, top_k=1)
        except Exception as _e:
            print(f"[WARN] Could not link anomaly to policy chunks: {_e}")

        flash("Anomalia criada manualmente a partir de log do ES.", "Sucesso")
        return jsonify({"ok": True, "log": src})
        
    except Exception as e:
        print(f"Erro ao criar anomalia a partir do log ES: {e}")
        db.session.rollback() 
        return jsonify({"error": str(e)}), 500