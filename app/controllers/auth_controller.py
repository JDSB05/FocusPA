from flask import render_template, request, redirect, url_for, flash
from flask_login import login_user, logout_user, current_user

from app.utils.others import get_client_ip, log_user_action

from ..extensions import db
from ..model import User, AccessLog


def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            if not getattr(user, 'is_approved', True):
                log_user_action(action='unapproved_login_attempt', resource='/login', user_id=user.id)
                flash('A sua conta aguarda aprovação por parte de um Administrador do SOC.', 'Aviso')
                return redirect(url_for('auth.login'))
            login_user(user)
            log_user_action(action='login', resource='/login', user_id=user.id)
            flash('Sessão iniciada com sucesso.', 'Sucesso')
            return redirect(url_for('main.dashboard'))
        log_user_action(action='failed_login', resource='/login', user_id=user.id if user else None)
        flash('Credenciais inválidas.', 'Erro')
    return render_template('pages/login.html')


def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        if not username or not email or not password:
            flash("Todos os campos são obrigatórios.", 'Erro')
        elif User.query.filter((User.username == username) | (User.email == email)).first():  # type: ignore
            flash('Utilizador ou email já existe no sistema.', 'Erro')
        else:
            user = User(username=username, email=email, is_approved=False, role='analyst')  # type: ignore
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            log_user_action(action='user_registered', resource='/register', user_id=user.id)
            flash('Registo efetuado com sucesso! A sua conta aguarda aprovação por parte de um Administrador do SOC.', 'Aviso')
            return redirect(url_for('auth.login'))
    return render_template('pages/register.html')


def logout():
    log_user_action(action='logout', resource='/logout')
    logout_user()
    flash('Saiu com sucesso.', 'Sucesso')
    return redirect(url_for('auth.login'))
