from flask import render_template, request, jsonify, flash
import flask
import json
from datetime import datetime, timedelta

from ..extensions import db
from ..model import Anomaly, Investigation
from ..services.policy_linker import link_anomaly_to_policy_chunks
from ..utils.pagination import paginate


def list_anomalies():
    """Lista anomalias com paginação e filtros do lado do servidor."""

    query = Anomaly.query

    # Filtro por existencia de investigação
    investigacao_param = request.args.get('investigacao')
    investigacao_filter = None
    if investigacao_param is not None:
        val = investigacao_param.strip().lower()
        if val in {'1', 'true', 't', 'yes', 'y', 'on'}:
            investigacao_filter = True
        elif val in {'0', 'false', 'f', 'no', 'n', 'off'}:
            investigacao_filter = False
    if investigacao_filter is not None:
        exists_q = Anomaly.investigations.any()
        query = query.filter(exists_q if investigacao_filter else ~exists_q)

    # Filtros adicionais
    severity = request.args.get('severity')
    if severity:
        query = query.filter(Anomaly.severity == severity)

    state = request.args.get('state')
    if state == 'resolved':
        query = query.filter_by(resolved=True, false_positive=False)
    elif state == 'unresolved':
        query = query.filter_by(resolved=False)
    elif state == 'false_positive':
        query = query.filter_by(false_positive=True)

    date_str = request.args.get('date')
    if date_str:
        try:
            start = datetime.strptime(date_str, '%Y-%m-%d')
            end = start + timedelta(days=1)
            query = query.filter(Anomaly.timestamp >= start, Anomaly.timestamp < end)
        except ValueError:
            pass

    items, pagination, start_page, end_page, args = paginate(
        query.order_by(Anomaly.timestamp.desc()), per_page=20
    )

    # Garante que cada anomalia tem o atributo .investigacao como True/False
    anomalies = []
    for a in items:
        a.investigacao = bool(a.investigations)   # True se tiver investigações, False se não
        anomalies.append(a)

    return render_template(
        'pages/anomalies.html',
        anomalies=anomalies,
        pagination=pagination,
        start_page=start_page,
        end_page=end_page,
        investigacao=investigacao_filter,
        args=args
    )

def get_anomaly(anomaly_id: int):
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    return jsonify({
        'id': anomaly.id,
        'timestamp': anomaly.timestamp.isoformat(),
        'source': anomaly.source,
        'description': anomaly.description,
        'severity': anomaly.severity,
        'resolved': anomaly.resolved,
        'resolved_at': anomaly.resolved_at.isoformat() if anomaly.resolved_at else None,
        'false_positive': anomaly.false_positive,
        'fp_source': anomaly.fp_source,
        'status': anomaly.status_label,
        'investigacao': getattr(anomaly, 'investigacao', None),
    })


def create_anomaly():
    data = request.get_json() or {}
    
    # Validação de segurança
    if not data.get('log_id') and not data.get('description'):
        return jsonify({'error': 'log_id e description são obrigatórios'}), 400

    anomaly = Anomaly(
        log_id=data.get('log_id', f"manual_{datetime.now().timestamp()}"), # Evita o erro NOT NULL
        source=data.get('source', 'manual'),
        description=data.get('description'),
        severity=data.get('severity', 'low'),
    )
    db.session.add(anomaly)
    db.session.commit()
    flash("Anomalia criada com sucesso", "Sucesso")

    # Link to policies via Chroma top match
    try:
        link_anomaly_to_policy_chunks(anomaly, top_k=1)
    except Exception as _e:
        print(f"[WARN] Could not link anomaly to policy chunks: {_e}")
    return jsonify({'id': anomaly.id}), 201


def update_anomaly(anomaly_id: int):
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    data = request.get_json() or {}
    for attr in ['source', 'description', 'severity']:
        if attr in data:
            setattr(anomaly, attr, data[attr])
    if data.get('resolved'):
        anomaly.mark_resolved()
    db.session.commit()
    flash("Anomalia atualizada com sucesso", "Sucesso")
    return jsonify({'message': 'updated'})


def delete_anomaly(anomaly_id: int):
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    db.session.delete(anomaly)
    db.session.commit()
    flash("Anomalia eliminada", "Sucesso")
    return jsonify({'message': 'deleted'})

def resolve_anomaly(anomaly_id: int):
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    if anomaly.resolved:
        flash("Anomalia já resolvida, não é possível resolver novamente", "Erro")
        return jsonify({'message': 'anomaly already resolved'}), 400
    anomaly.mark_resolved()
    db.session.commit()
    from app.utils.others import log_user_action
    log_user_action('resolve_anomaly', f'/anomalies/{anomaly_id}')
    flash("Anomalia marcada como resolvida", "Sucesso")
    return jsonify({'message': 'resolved'})


def mark_false_positive(anomaly_id: int):
    """Marca (ou desmarca, com ?undo=1) uma anomalia como falso positivo, por
    decisão do analista. Sobrepõe-se ou confirma a decisão automática do RCA."""
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    undo = request.args.get('undo', '').lower() in {'1', 'true', 'yes'}
    from app.utils.others import log_user_action
    if undo:
        anomaly.unmark_false_positive()
        db.session.commit()
        log_user_action('revert_false_positive', f'/anomalies/{anomaly_id}')
        flash("Falso positivo revertido — anomalia reaberta", "Sucesso")
        return jsonify({'message': 'reverted', 'status': anomaly.status_label})
    if anomaly.false_positive:
        flash("A anomalia já está marcada como falso positivo", "Aviso")
        return jsonify({'message': 'already false positive'}), 400
    anomaly.mark_false_positive(source="analyst")
    db.session.commit()
    log_user_action('mark_false_positive', f'/anomalies/{anomaly_id}')
    flash("Anomalia marcada como falso positivo", "Sucesso")
    return jsonify({'message': 'false_positive', 'status': anomaly.status_label})

def extract_log_metadata(logs_or_doc):
    """
    Extrai o utilizador (User) e o código do evento (EventID) de um log ou lista de logs.
    Trata formatos Sysmon/LMD (ex: EventID="1.0" -> "1", User="STEFANIA\\altinistef").
    """
    if not logs_or_doc:
        return None, None

    doc = {}
    if isinstance(logs_or_doc, list):
        if len(logs_or_doc) > 0:
            doc = logs_or_doc[0]
    elif isinstance(logs_or_doc, dict):
        doc = logs_or_doc

    if not doc or not isinstance(doc, dict):
        return None, None

    # 1. Extração de EventID / EventCode
    raw_event = (
        doc.get("EventID")
        or doc.get("event_id")
        or doc.get("EventCode")
        or doc.get("event_code")
    )
    event_code = None
    if raw_event is not None:
        evt_str = str(raw_event).strip()
        if evt_str not in ("", "0", "0.0", "nan", "None", "-"):
            try:
                event_code = str(int(float(evt_str)))
            except (ValueError, TypeError):
                event_code = evt_str

    # 2. Extração do Utilizador (User)
    raw_user = (
        doc.get("User")
        or doc.get("user")
        or doc.get("UserID")
        or doc.get("SourceUser")
        or doc.get("TargetUser")
        or doc.get("ParentUser")
    )
    user = None
    if raw_user is not None:
        usr_str = str(raw_user).strip()
        if usr_str not in ("", "0", "0.0", "nan", "None", "-"):
            user = usr_str

    return user, event_code


def create_anomaly_core(log_id: str, source: str, description: str, severity: str = 'low',
                        false_positive: bool = False, window_es_ids: str | None = None,
                        user: str | None = None, event_code: str | None = None) -> Anomaly:
    """
    Função de negócio pura. Pode ser chamada pelo Daemon ou pela Web.

    false_positive: quando o 2.º estágio (RCA) conclui que a janela é benigna,
    a deteção do 1.º estágio foi um falso positivo — a anomalia é criada já
    marcada como tal (fonte 'rca'), para o analista poder filtrá-la e auditar
    a taxa de filtragem do pipeline.
    """
    from app.model import db, Anomaly
    from app.services.policy_linker import link_anomaly_to_policy_chunks

    anomaly = Anomaly(
        log_id=log_id,
        source=source,
        description=description,
        severity=severity,
        window_es_ids=window_es_ids,
        user=user,
        event_code=event_code
    )
    if false_positive:
        anomaly.mark_false_positive(source="rca")
    db.session.add(anomaly)
    db.session.flush() # Importante: flush em vez de commit para manter a atomicidade

    # Ligar às políticas via Chroma (herdado do teu controlador original)
    try:
        link_anomaly_to_policy_chunks(anomaly, top_k=1)
    except Exception as e:
        print(f"[WARN] Falha ao ligar anomalia às políticas: {e}", flush=True)
        
    return anomaly


def get_raw_es_log(anomaly_id: int):
    """Obtém o registo bruto do Elasticsearch associado a esta anomalia.
    Verifica se o log_id é um ID válido de documento no Elasticsearch.
    Atualiza user e event_code se faltarem no registo da BD.
    """
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    log_id = str(anomaly.log_id or '').strip()

    from app.services.elastic import get_es_client, get_log_individual_by_id, get_logs_by_ids

    is_window_id = log_id.startswith('win_') or log_id.startswith('janela_') or log_id.startswith('manual_') or not log_id

    def _sync_anomaly_metadata(target_doc):
        if not target_doc or not isinstance(target_doc, dict):
            return
        ext_user, ext_event = extract_log_metadata(target_doc)
        updated = False
        if not anomaly.user and ext_user:
            anomaly.user = ext_user
            updated = True
        if not anomaly.event_code and ext_event:
            anomaly.event_code = ext_event
            updated = True
        if updated:
            try:
                db.session.commit()
            except Exception as _e:
                db.session.rollback()

    # 1. Se for um ID de documento direto (não janela / não manual)
    if log_id and not is_window_id:
        doc = get_log_individual_by_id(log_id)
        if doc and doc.get('es_id'):
            _sync_anomaly_metadata(doc)
            ext_u, ext_e = extract_log_metadata(doc)
            return jsonify({
                'ok': True,
                'is_valid_es_id': True,
                'log_id': log_id,
                'log': doc,
                'user': anomaly.user or ext_u,
                'event_code': anomaly.event_code or ext_e,
                'type': 'direct_id'
            })

    # 1b. Anomalia de janela (win_*) com os es_ids reais guardados na deteção:
    #     reconstrói a janela completa via mget e devolve os logs verdadeiros.
    if anomaly.window_es_ids:
        try:
            ids = json.loads(anomaly.window_es_ids)
        except (ValueError, TypeError):
            ids = []
        docs = get_logs_by_ids(ids) if ids else []
        if docs:
            _sync_anomaly_metadata(docs[0])
            ext_u, ext_e = extract_log_metadata(docs[0])
            return jsonify({
                'ok': True,
                'is_valid_es_id': True,
                'log_id': log_id,
                'log': docs[0],
                'related_logs': docs,
                'user': anomaly.user or ext_u,
                'event_code': anomaly.event_code or ext_e,
                'type': 'window_logs',
                'window_size': len(docs),
                'notice': (
                    f'Anomalia de Janela de Deteção (LogLLM): o RCA não fixou um único evento '
                    f'de causa-raiz, por isso são apresentados os {len(docs)} logs reais que compõem '
                    f'a janela investigada.'
                )
            })

    # 2. Se for uma Janela Temporal ou ID sintético, tentar pesquisar no ES
    try:
        cliente = get_es_client()
        search_query = log_id if log_id else (anomaly.description or '')
        res = cliente.search(
            index="lmd-windows-logs-raw",
            body={
                "query": {
                    "multi_match": {
                        "query": search_query,
                        "fields": ["_id", "window_id", "CommandLine", "Image", "User", "Computer", "TargetObject", "TargetFilename"]
                    }
                },
                "size": 5
            }
        )
        hits = res.get('hits', {}).get('hits', [])
        if hits:
            docs = []
            for h in hits:
                d = h.get('_source', {})
                d['es_id'] = h['_id']
                docs.append(d)
            _sync_anomaly_metadata(docs[0])
            ext_u, ext_e = extract_log_metadata(docs[0])
            return jsonify({
                'ok': True,
                'is_valid_es_id': not is_window_id,
                'log_id': log_id,
                'log': docs[0],
                'related_logs': docs,
                'user': anomaly.user or ext_u,
                'event_code': anomaly.event_code or ext_e,
                'type': 'search_match',
                'notice': 'Esta anomalia refere-se a uma Janela Temporal de Deteção (LogLLM). Apresentado log representativo encontrado no Elasticsearch.' if is_window_id else None
            })
    except Exception as e:
        print(f"[ELASTIC] Aviso ao pesquisar log para a anomalia {anomaly_id}: {e}")

    # 3. Aviso explicativo quando não existe um ID válido de documento no Elasticsearch
    mensagem_aviso = (
        f'Não existe um ID de documento individual válido do Elasticsearch para a anomalia #{anomaly_id}. '
        f'O identificador registado ("{log_id}") refere-se a uma Janela Temporal de Deteção (LogLLM) ou evento sintético.'
    ) if is_window_id else f'Não foi encontrado um documento indexado no Elasticsearch para o ID "{log_id}".'

    return jsonify({
        'ok': False,
        'is_valid_es_id': False,
        'message': mensagem_aviso,
        'anomaly': {
            'id': anomaly.id,
            'log_id': anomaly.log_id,
            'source': anomaly.source,
            'description': anomaly.description,
            'severity': anomaly.severity,
            'user': anomaly.user,
            'event_code': anomaly.event_code,
            'reasoning': anomaly.reasoning,
            'timestamp': anomaly.timestamp.isoformat() if anomaly.timestamp else None
        }
    })