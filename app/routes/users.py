"""Rotas de Gestão de Utilizadores e Aprovação SOC."""

from flask import Blueprint
from flask_login import login_required

from ..controllers import user_controller

users_bp = Blueprint('users', __name__, url_prefix='/users')

users_bp.route('/', methods=['GET'], endpoint='list_users')(
    login_required(user_controller.list_users)
)
users_bp.route('/<int:user_id>/approve', methods=['POST'], endpoint='approve_user')(
    login_required(user_controller.approve_user)
)
users_bp.route('/<int:user_id>/reject', methods=['POST'], endpoint='reject_user')(
    login_required(user_controller.reject_user)
)
users_bp.route('/<int:user_id>/role', methods=['POST'], endpoint='change_role')(
    login_required(user_controller.change_role)
)
users_bp.route('/<int:user_id>', methods=['DELETE'], endpoint='delete_user')(
    login_required(user_controller.delete_user)
)
users_bp.route('/create', methods=['POST'], endpoint='create_user')(
    login_required(user_controller.create_user_admin)
)
