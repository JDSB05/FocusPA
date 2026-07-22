from flask import jsonify, request, render_template, send_file, redirect, url_for, flash
from io import BytesIO
from flask_login import current_user
from datetime import datetime, timedelta
from ..model import Anomaly, Investigation, File, db, Note
from ..utils.pagination import paginate

def investigation_dropdown():
    q = request.args.get('q', '').strip()
    query = Investigation.query.filter_by(state='open')
    if q:
        if q.isdigit():
            query = query.filter((Investigation.id == int(q)) | (Investigation.title.ilike(f'%{q}%')))
        else:
            query = query.filter((Investigation.title.ilike(f'%{q}%')) | (Investigation.description.ilike(f'%{q}%')))
    
    investigations = query.order_by(Investigation.created_at.desc()).limit(30).all()
    return jsonify([{
        'id': i.id,
        'title': i.title or f"Investigação #{i.id}",
        'created_at': i.created_at.strftime('%d/%m/%Y %H:%M') if i.created_at else '',
        'anomalies_count': len(i.anomalies)
    } for i in investigations])

def start_investigation(anomaly_id):
    # Obter a anomalia
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    
    # Criar a investigação associada à anomalia
    inv = Investigation()
    inv.title = f"Investigação {anomaly.id}"
    inv.description = anomaly.description
    inv.responsible_id = current_user.id
    # Associar a anomalia à investigação, se tiver relação Many-to-Many
    inv.anomalies.append(anomaly)
    
    db.session.add(inv)
    db.session.commit()
    from app.utils.others import log_user_action
    log_user_action('start_investigation', f'/investigations/{inv.id}')
    flash("Investigação criada", "Sucesso")
    return jsonify({"message": "Investigação criada", "investigation_id": inv.id}), 201

def complete_investigation(id):
    investigation = Investigation.query.get_or_404(id)

    if investigation.state == "closed":
        flash("Investigação já se encontra concluída", "Aviso")
        return jsonify({"message": "Investigação já se encontra concluída"}), 400

    investigation.state = "closed"
    db.session.commit()
    from app.utils.others import log_user_action
    log_user_action('complete_investigation', f'/investigations/{id}')
    flash("Investigação concluída com sucesso", "Sucesso")
    return jsonify({"message": "Investigação concluída com sucesso"})

def list_investigations():
    """Lista investigações com filtros e paginação reutilizável."""

    query = Investigation.query

    state = request.args.get('state')
    if state:
        query = query.filter(Investigation.state == state)

    date_str = request.args.get('date')
    if date_str:
        try:
            start = datetime.strptime(date_str, '%Y-%m-%d')
            end = start + timedelta(days=1)
            query = query.filter(Investigation.created_at >= start, Investigation.created_at < end)
        except ValueError:
            pass

    items, pagination, start_page, end_page, args = paginate(
        query.order_by(Investigation.created_at.desc()), per_page=20
    )

    return render_template(
        'pages/investigations.html',
        investigations=items,
        pagination=pagination,
        start_page=start_page,
        end_page=end_page,
        args=args
    )

def investigation_detail(id):
    investigation = Investigation.query.get_or_404(id)
    return render_template("pages/investigation_detail.html", investigation=investigation)

def add_anomaly(inv_id, anomaly_id):
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    investigation = Investigation.query.get_or_404(inv_id)

    if anomaly and investigation:
        try:
            investigation.anomalies.append(anomaly)  # assumindo relacionamento many-to-many
            db.session.commit()
            flash("Anomalia adicionada à investigação", "Sucesso")
            return '', 204
        except Exception as e:
            flash("Erro ao adicionar anomalia à investigação", "Erro")
            return '', 500
    return 'Anomalia ou Investigação não encontrada', 404

def remove_anomaly(inv_id, anomaly_id):
    anomaly = Anomaly.query.get_or_404(anomaly_id)
    investigation = Investigation.query.get_or_404(inv_id)
    if anomaly in investigation.anomalies:
        investigation.anomalies.remove(anomaly)
        db.session.commit()
        flash("Anomalia removida da investigação", "Sucesso")
    return redirect(url_for('investigation.detail', id=inv_id))

def upload_file(inv_id):
    f = request.files['file']
    file = File()
    file.investigation_id = inv_id
    file.filename = f.filename
    file.data = f.read()
    file.mimetype = f.mimetype
    db.session.add(file)
    db.session.commit()
    flash("Ficheiro carregado", "Sucesso")
    return redirect(url_for('investigation.detail', id=inv_id))

def delete_file(inv_id, file_id):
    file = File.query.get_or_404(file_id)
    db.session.delete(file)
    db.session.commit()
    flash("Ficheiro eliminado", "Sucesso")
    return redirect(url_for('investigation.detail', id=inv_id))

def download_file(inv_id, file_id):
    file = File.query.get_or_404(file_id)
    return send_file(
        BytesIO(file.data),
        mimetype=file.mimetype or "application/octet-stream",
        as_attachment=True,
        download_name=file.filename
    )

def add_note(inv_id):
    content = request.form.get("content")  # lê o campo 'content' do formulário
    if content:
        note = Note()
        note.content = content
        note.investigation_id = inv_id
        db.session.add(note)
        db.session.commit()
        flash("Nota adicionada", "Sucesso")
    else:
        flash("Conteúdo da nota em falta", "Aviso")
    return redirect(url_for('investigation.detail', id=inv_id))

def delete_note(inv_id, note_id):
    note = Note.query.get_or_404(note_id)
    db.session.delete(note)
    db.session.commit()
    flash("Nota eliminada", "Sucesso")
    return redirect(url_for('investigation.detail', id=inv_id))

# Adiciona ao teu investigation_controller.py

def auto_create_investigation(anomaly_db_id, rca_report, suggested_title=None, policy_context=None):
    anomaly = Anomaly.query.get(anomaly_db_id)
    if not anomaly:
        return None

    if anomaly.investigations:
        return anomaly.investigations[0].id

    # Se o LLM não enviar título, geramos um fallback seguro
    final_title = suggested_title if suggested_title else f"Investigação: {anomaly.log_id}"
    description = rca_report
    if policy_context:
        description = f"{policy_context}\n\n{rca_report}"

    inv = Investigation()
    inv.title = final_title
    inv.description = description
    inv.state = "open"
    
    inv.anomalies.append(anomaly)
    db.session.add(inv)
    db.session.commit()
    
    return inv.id