"""Controller de Gestão de Utilizadores e Aprovações SOC."""

from flask import render_template, request, jsonify, redirect, url_for, flash
from flask_login import current_user

from app.extensions import db
from app.model import User
from app.utils.others import log_user_action


def list_users():
    """Lista todos os utilizadores da plataforma com métricas KPI."""
    users = User.query.order_by(User.created_at.desc()).all()
    
    total_users = len(users)
    pending_count = sum(1 for u in users if not getattr(u, 'is_approved', True))
    admin_count = sum(1 for u in users if getattr(u, 'role', 'analyst') == 'admin')
    analyst_count = sum(1 for u in users if getattr(u, 'role', 'analyst') == 'analyst' and getattr(u, 'is_approved', True))

    return render_template(
        'pages/users.html',
        users=users,
        total_users=total_users,
        pending_count=pending_count,
        admin_count=admin_count,
        analyst_count=analyst_count,
    )


def approve_user(user_id: int):
    """Aprova a conta de um utilizador pendente."""
    user = User.query.get_or_404(user_id)
    user.is_approved = True
    db.session.commit()

    log_user_action(action='approve_user', resource=f'/users/{user_id}/approve')
    flash(f"Conta do utilizador '{user.username}' aprovada com sucesso.", "Sucesso")
    return jsonify({"ok": True, "message": f"Utilizador '{user.username}' aprovado."})


def reject_user(user_id: int):
    """Rejeita ou desativa a conta de um utilizador."""
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        return jsonify({"ok": False, "error": "Não pode rejeitar/desativar a sua própria conta."}), 400

    user.is_approved = False
    db.session.commit()

    log_user_action(action='reject_user', resource=f'/users/{user_id}/reject')
    flash(f"Acesso do utilizador '{user.username}' suspenso/rejeitado.", "Aviso")
    return jsonify({"ok": True, "message": f"Acesso do utilizador '{user.username}' suspenso."})


def change_role(user_id: int):
    """Alterna a função do utilizador entre 'admin' e 'analyst'."""
    user = User.query.get_or_404(user_id)
    data = request.get_json(silent=True) or request.form.to_dict()
    new_role = data.get('role', 'analyst').lower()

    if new_role not in {'admin', 'analyst'}:
        return jsonify({"ok": False, "error": "Função inválida."}), 400

    user.role = new_role
    db.session.commit()

    log_user_action(action='change_role', resource=f'/users/{user_id}/role')
    flash(f"Função de '{user.username}' alterada para '{new_role.upper()}'.", "Sucesso")
    return jsonify({"ok": True, "message": f"Função de '{user.username}' atualizada."})


def delete_user(user_id: int):
    """Elimina um utilizador da base de dados."""
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        return jsonify({"ok": False, "error": "Não pode eliminar a sua própria conta."}), 400

    username = user.username
    db.session.delete(user)
    db.session.commit()

    log_user_action(action='delete_user', resource=f'/users/{user_id}')
    flash(f"Utilizador '{username}' eliminado.", "Sucesso")
    return jsonify({"ok": True, "message": f"Utilizador '{username}' eliminado."})


def create_user_admin():
    """Cria diretamente uma conta de utilizador já aprovada."""
    data = request.get_json(silent=True) or request.form.to_dict()
    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '').strip()
    role = data.get('role', 'analyst').strip().lower()

    if not username or not email or not password:
        return jsonify({"ok": False, "error": "Todos os campos são obrigatórios."}), 400

    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"ok": False, "error": "Utilizador ou email já existe."}), 400

    user = User(username=username, email=email, is_approved=True, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    log_user_action(action='admin_create_user', resource='/users/create')
    flash(f"Conta de '{username}' criada e aprovada como '{role.upper()}'.", "Sucesso")
    return jsonify({"ok": True, "message": f"Conta de '{username}' criada com sucesso."}), 201
