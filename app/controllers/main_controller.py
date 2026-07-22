import os
from datetime import datetime, timedelta
from typing import Counter
from flask import render_template, request, jsonify, get_flashed_messages
from ..extensions import db
from ..model import Anomaly, AccessLog, Policy, AnomalyPolicyLink, Investigation, User
from sqlalchemy.orm import joinedload

from ..services.elastic import es


def dashboard():
    total = Anomaly.query.count()
    resolved_count = Anomaly.query.filter_by(resolved=True).count()
    compliance_rate = round((resolved_count / total) * 100, 1) if total else 0

    # Cartões KPI avançados
    active_critical = Anomaly.query.filter(
        Anomaly.resolved.is_(False),
        Anomaly.false_positive.is_(False),
        Anomaly.severity.in_(['critical', 'high'])
    ).count()

    fp_total = Anomaly.query.filter_by(false_positive=True).count()
    fp_rca = Anomaly.query.filter_by(false_positive=True, fp_source='rca').count()
    fp_analyst = Anomaly.query.filter_by(false_positive=True, fp_source='analyst').count()
    fp_rate = round((fp_total / total) * 100, 1) if total else 0

    investigations_count = Investigation.query.count()

    # Gráfico de linhas (últimos 14 dias - triplo indicador: total, falsos positivos, resolvidos)
    end = datetime.utcnow().date()
    start = end - timedelta(days=13)
    labels, data_total, data_fp, data_resolved = [], [], [], []
    for i in range(14):
        dia = start + timedelta(days=i)
        count_total = Anomaly.query.filter(db.func.date(Anomaly.timestamp) == dia).count()
        count_fp = Anomaly.query.filter(db.func.date(Anomaly.timestamp) == dia, Anomaly.false_positive.is_(True)).count()
        count_res = Anomaly.query.filter(db.func.date(Anomaly.timestamp) == dia, Anomaly.resolved.is_(True)).count()
        labels.append(dia.strftime('%d/%m'))
        data_total.append(count_total)
        data_fp.append(count_fp)
        data_resolved.append(count_res)

    # Funil do 2.º Estágio (LogLLM -> RCA -> Confirmado vs FP)
    confirmed_attacks = total - fp_total
    pipeline_funnel = {
        'labels': ['LogLLM (Deteções)', 'Investigações RCA', 'Ataques Confirmados', 'Falsos Positivos Filtrados'],
        'data': [total, investigations_count, confirmed_attacks, fp_total]
    }

    # Contagem por severidade completa (low, medium, high, critical)
    severities = ['low', 'medium', 'high', 'critical']
    severity_labels_map = {'low': 'Baixa', 'medium': 'Média', 'high': 'Alta', 'critical': 'Crítica'}
    severity_counts = {severity_labels_map[s]: Anomaly.query.filter_by(severity=s).count() for s in severities}

    # Contagem de estados (Pendentes, Resolvidas, Falsos Positivos)
    pending_count = Anomaly.query.filter(Anomaly.resolved.is_(False), Anomaly.false_positive.is_(False)).count()
    resolved_pure = Anomaly.query.filter(Anomaly.resolved.is_(True), Anomaly.false_positive.is_(False)).count()
    status_counts = {
        'Pendentes': pending_count,
        'Resolvidas': resolved_pure,
        'Falsos Positivos': fp_total
    }

    # Violação de Políticas Internas (Top 5 políticas com anomalias associadas)
    policy_links_query = (
        db.session.query(AnomalyPolicyLink.policy_name, db.func.count(AnomalyPolicyLink.id).label('link_count'))
        .group_by(AnomalyPolicyLink.policy_name)
        .order_by(db.desc('link_count'))
        .limit(5)
        .all()
    )
    policy_counts = {pname: count for pname, count in policy_links_query} if policy_links_query else {}

    # Top 5 anomalias mais recentes
    top_anomalies = (Anomaly.query.order_by(Anomaly.timestamp.desc())
                     .limit(5)
                     .all())

    return render_template(
        'pages/dashboard.html',
        total_anomalies=total,
        compliance_rate=compliance_rate,
        active_critical=active_critical,
        fp_total=fp_total,
        fp_rca=fp_rca,
        fp_analyst=fp_analyst,
        fp_rate=fp_rate,
        investigations_count=investigations_count,
        chart_labels=labels,
        chart_data_total=data_total,
        chart_data_fp=data_fp,
        chart_data_resolved=data_resolved,
        pipeline_funnel=pipeline_funnel,
        severity_counts=severity_counts,
        status_counts=status_counts,
        policy_counts=policy_counts,
        top_anomalies=top_anomalies
    )


def access_control():
    logs = (AccessLog.query
            .options(joinedload(AccessLog.user))
            .order_by(AccessLog.timestamp.desc())
            .limit(100)
            .all())

    # Cartões KPI de Acesso
    kpi_total = AccessLog.query.count()
    kpi_logins = AccessLog.query.filter_by(action='login').count()
    kpi_failed = AccessLog.query.filter_by(action='failed_login').count()
    
    unique_ips_query = db.session.query(db.func.count(db.distinct(AccessLog.ip_address))).scalar()
    kpi_unique_ips = unique_ips_query if unique_ips_query else 0

    # Evolução diária (últimos 14 dias - logins vs falhas vs auditoria)
    end = datetime.utcnow().date()
    start = end - timedelta(days=13)
    daily_labels, daily_logins, daily_failed, daily_audit = [], [], [], []
    for i in range(14):
        dia = start + timedelta(days=i)
        l_count = AccessLog.query.filter(db.func.date(AccessLog.timestamp) == dia, AccessLog.action == 'login').count()
        f_count = AccessLog.query.filter(db.func.date(AccessLog.timestamp) == dia, AccessLog.action == 'failed_login').count()
        a_count = AccessLog.query.filter(db.func.date(AccessLog.timestamp) == dia, AccessLog.action.notin_(['login', 'failed_login'])).count()
        
        daily_labels.append(dia.strftime('%d/%m'))
        daily_logins.append(l_count)
        daily_failed.append(f_count)
        daily_audit.append(a_count)

    # Tipos de Ação (Mapeamento amigável PT)
    action_map = {
        'login': 'Autenticação',
        'failed_login': 'Falha de Autenticação',
        'logout': 'Encerramento de Sessão',
        'resolve_anomaly': 'Resolução de Anomalia',
        'mark_false_positive': 'Falso Positivo',
        'start_investigation': 'Nova Investigação',
        'view_logs': 'Consulta de Logs',
        'update_policy': 'Gestão de Políticas'
    }
    raw_action_counts = Counter([log.action for log in AccessLog.query.all()])
    action_counts = {action_map.get(k, k): v for k, v in raw_action_counts.items()}

    # Distribuição por hora do dia (0h-23h)
    hourly_counts = [0] * 24
    all_logs = AccessLog.query.all()
    for l in all_logs:
        if l.timestamp:
            hourly_counts[l.timestamp.hour] += 1

    # Top Utilizadores mais ativos
    user_counts_query = (
        db.session.query(AccessLog.user_id, db.func.count(AccessLog.id).label('acount'))
        .filter(AccessLog.user_id.isnot(None))
        .group_by(AccessLog.user_id)
        .order_by(db.desc('acount'))
        .all()
    )
    user_map = {u.id: u.username for u in User.query.all()}
    top_users = {user_map.get(uid, f'User #{uid}'): count for uid, count in user_counts_query}

    return render_template(
        'pages/access_control.html',
        logs=logs,
        kpi_total=kpi_total,
        kpi_logins=kpi_logins,
        kpi_failed=kpi_failed,
        kpi_unique_ips=kpi_unique_ips,
        daily_labels=daily_labels,
        daily_logins=daily_logins,
        daily_failed=daily_failed,
        daily_audit=daily_audit,
        action_counts=action_counts,
        hourly_counts=hourly_counts,
        top_users=top_users
    )


def compliance():
    policies = Policy.query.order_by(Policy.name).all()

    # Compute per-policy totals using links
    per_policy = []
    for p in policies:
        # All anomalies linked to this policy
        total = (db.session.query(Anomaly)
                 .join(AnomalyPolicyLink, AnomalyPolicyLink.anomaly_id == Anomaly.id)
                 .filter(AnomalyPolicyLink.policy_name == p.name)
                 .count())

        resolved = (db.session.query(Anomaly)
                    .join(AnomalyPolicyLink, AnomalyPolicyLink.anomaly_id == Anomaly.id)
                    .filter(AnomalyPolicyLink.policy_name == p.name, Anomaly.resolved.is_(True))
                    .count())

        rate = round((resolved / total) * 100, 2) if total else 100.0
        per_policy.append({
            'policy': p,
            'total': total,
            'resolved': resolved,
            'rate': rate,
        })

    # Global rate on linked anomalies (fallback to all anomalies if none linked yet)
    linked_total = db.session.query(AnomalyPolicyLink).count()
    if linked_total:
        total_anoms = (db.session.query(Anomaly)
                       .join(AnomalyPolicyLink, AnomalyPolicyLink.anomaly_id == Anomaly.id)
                       .count())
        resolved_anoms = (db.session.query(Anomaly)
                          .join(AnomalyPolicyLink, AnomalyPolicyLink.anomaly_id == Anomaly.id)
                          .filter(Anomaly.resolved.is_(True))
                          .count())
    else:
        total_anoms = Anomaly.query.count()
        resolved_anoms = Anomaly.query.filter_by(resolved=True).count()

    global_rate = round((resolved_anoms / total_anoms) * 100, 2) if total_anoms else 0

    return render_template('pages/compliance.html',
                           per_policy=per_policy,
                           global_rate=global_rate)


def flashes_json():
    """Return and clear Flask flashed messages as JSON list of [category, message]."""
    msgs = get_flashed_messages(with_categories=True)
    return jsonify(msgs)


def chat():
    rag_model = os.getenv('CHAT_LLM_MODEL', 'gemma2:9b')
    return render_template('pages/chat.html', rag_model=rag_model)


def receber_log():
    log = request.get_json()
    if log is None:
        return jsonify({'Erro': 'Invalid or missing JSON in request'}), 400
    log['timestamp'] = datetime.now().isoformat()
    res = es.index(index='logs_security', document=log)
    return jsonify(res['result'])


def procurar_logs():
    termo = request.args.get('q', '')
    res = es.search(index='logs_security', body={
        'query': {'match': {'message': termo}},
        'size': 10
    })
    hits = [hit['_source'] for hit in res['hits']['hits']]
    return jsonify(hits)
