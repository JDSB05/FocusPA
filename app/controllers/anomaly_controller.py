from flask import render_template, request, jsonify, flash
import flask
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
        query = query.filter_by(resolved=True)
    elif state == 'unresolved':
        query = query.filter_by(resolved=False)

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
    flash("Anomalia marcada como resolvida", "Sucesso")
    return jsonify({'message': 'resolved'})

def create_anomaly_core(log_id: str, source: str, description: str, severity: str = 'low') -> Anomaly:
    """
    Função de negócio pura. Pode ser chamada pelo Daemon ou pela Web.
    """
    from app.model import db, Anomaly
    from app.services.policy_linker import link_anomaly_to_policy_chunks
    
    anomaly = Anomaly(
        log_id=log_id,
        source=source,
        description=description,
        severity=severity
    )
    db.session.add(anomaly)
    db.session.flush() # Importante: flush em vez de commit para manter a atomicidade

    # Ligar às políticas via Chroma (herdado do teu controlador original)
    try:
        link_anomaly_to_policy_chunks(anomaly, top_k=1)
    except Exception as e:
        print(f"[WARN] Falha ao ligar anomalia às políticas: {e}", flush=True)
        
    return anomaly