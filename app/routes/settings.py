from flask import Blueprint
from flask_login import login_required

from ..controllers import settings_controller

settings_bp = Blueprint('settings', __name__, url_prefix='/settings')

settings_bp.route('/', endpoint='page')(login_required(settings_controller.settings_page))
settings_bp.route('/daemon/status', endpoint='daemon_status')(login_required(settings_controller.daemon_status))
settings_bp.route('/daemon/start', methods=['POST'], endpoint='daemon_start')(login_required(settings_controller.daemon_start))
settings_bp.route('/daemon/stop', methods=['POST'], endpoint='daemon_stop')(login_required(settings_controller.daemon_stop))
settings_bp.route('/daemon/stop_pid', methods=['POST'], endpoint='daemon_stop_pid')(login_required(settings_controller.daemon_stop_pid))
settings_bp.route('/daemon/scan', endpoint='daemon_scan')(login_required(settings_controller.daemon_scan))
settings_bp.route('/env', methods=['POST'], endpoint='env_save')(login_required(settings_controller.env_save))
