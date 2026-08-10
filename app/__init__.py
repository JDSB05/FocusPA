# app/__init__.py

from datetime import timedelta, datetime
import os
import sys
from pathlib import Path
import threading
from flask import Flask, jsonify, redirect, request, session, url_for
from flask_login import current_user
from apscheduler.schedulers.background import BackgroundScheduler

from app.controllers.rag_controller import ask_llm, ask_llm_stream, delete_think_stream
from app.utils.others import ensure_model
#from .services.anomaly_service import testar_causalidade
from .config import Config
from .extensions import db, login_manager, migrate
from .routes import (
    main_bp,
    auth_bp,
    policy_bp,
    security_policy_bp,
    anomaly_bp,
    investigation_bp,
    accesslog_bp,
    rag_bp,
    log_bp,
    settings_bp,
    users_bp,
)
from .model import Anomaly, User, create_test_anomalies, create_investigation
from dotenv import load_dotenv

if (load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '.env'))):
    print("[INFO] .env file loaded successfully")
else:
    print("[WARNING] No .env file found in the directory: ", os.path.dirname(__file__))

LLM_MODEL = os.getenv("LLM_MODEL", "deepseek-r1")
LLM_MODEL_LIGHT = os.getenv("LLM_MODEL_LIGHT", "deepseek-coder-v2")

def start_mcp_server_if_needed():
    """Arranca o mcp_server.py automaticamente com a app (MCP_AUTOSTART=1,
    por omissão ativo). Se a porta 9400 já estiver ocupada (arrancado à mão
    ou por outra instância), não faz nada. O guard FOCUSPA_MCP_AUTOSPAWNED
    evita duplo arranque com o reloader do Flask (o filho herda o env)."""
    if os.getenv("MCP_AUTOSTART", "1").strip().lower() in ("0", "false", "no"):
        return
    if os.environ.get("FOCUSPA_MCP_AUTOSPAWNED") == "1":
        return

    import socket
    mcp_port = int(os.getenv("MCP_PORT", "9400"))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        if s.connect_ex(("127.0.0.1", mcp_port)) == 0:
            print(f"[INFO] MCP server já ativo na porta {mcp_port} — autostart ignorado.")
            return

    import subprocess
    project_root = Path(__file__).resolve().parent.parent
    log_dir = project_root / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = open(log_dir / "mcp_server_autostart.log", "a", encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project_root)
    env["PYTHONUTF8"] = "1"
    try:
        proc = subprocess.Popen(
            [sys.executable, str(project_root / "mcp_server.py")],
            cwd=str(project_root),
            stdout=log_file,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        os.environ["FOCUSPA_MCP_AUTOSPAWNED"] = "1"
        print(f"[INFO] MCP server arrancado automaticamente (PID {proc.pid}, porta {mcp_port}; "
              f"log em logs/mcp_server_autostart.log)")
    except Exception as e:
        print(f"[WARNING] Falha no autostart do MCP server: {e}")


def start_anomaly_service_daemon():
    """
    Inicia el daemon del anomaly service en un thread separado.
    El daemon ejecuta cada 5 minutos para monitorear logs HDFS.
    """
    def run_anomaly_daemon():
        try:
            print("[INFO] Iniciando o anomaly service daemon em thread separado...")
            import time
            print("[INFO] Esperar 60 segundos para que o Flask termine de inicializar...")
            sys.stdout.flush()
            time.sleep(60)
            
            # Limpiar VRAM antes de cargar los modelos del daemon
            try:
                import torch
                torch.cuda.empty_cache()
                torch.cuda.synchronize()
                print("[INFO] CUDA cache limpo e sincronizado antes de carregar o daemon")
                sys.stdout.flush()
            except:
                pass
            
            from app.services.anomaly_service import iniciar_servico
            iniciar_servico()
        except KeyboardInterrupt:
            print("[INFO] Anomaly service daemon detenido por KeyboardInterrupt")
        except Exception as e:
            print(f"[ERROR] Error en anomaly service daemon: {e}")
            import traceback
            traceback.print_exc()
    
    # Crear e iniciar thread como daemon para que se cierre con la app
    daemon_thread = threading.Thread(target=run_anomaly_daemon, daemon=True, name="AnomalyServiceDaemon")
    daemon_thread.start()
    print("[INFO] Anomaly service daemon thread iniciado")

def create_app(config_class: type = Config) -> Flask:
    """Application factory."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Inicializa extensões
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    setattr(login_manager, 'login_view', 'auth.login')

    @login_manager.user_loader
    def load_user(user_id: str):
        return User.query.get(int(user_id))
    
    @login_manager.unauthorized_handler
    def unauthorized():
        if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return jsonify({"error": "Not authenticated"}), 401
        return redirect(url_for('auth.login'))


    # Sessões permanentes
    app.permanent_session_lifetime = timedelta(minutes=30)

    @app.before_request
    def refresh_session():
        if current_user.is_authenticated:
            session.permanent = True

    # Blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(policy_bp)
    app.register_blueprint(security_policy_bp)
    app.register_blueprint(anomaly_bp)
    app.register_blueprint(investigation_bp)
    app.register_blueprint(accesslog_bp)
    app.register_blueprint(rag_bp)
    app.register_blueprint(log_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(users_bp)

    # Cria tabelas se não existirem
    with app.app_context():
        try:
            print("[INFO] Tentando conectar à BD e criar tabelas...")
            db.create_all()
            print("[INFO] Tabelas criadas com sucesso")

            # Migração ligeira e idempotente: db.create_all() não altera tabelas
            # já existentes, por isso garantimos aqui as colunas novas de falso
            # positivo (Postgres suporta ADD COLUMN IF NOT EXISTS).
            try:
                from sqlalchemy import text
                for ddl in (
                    "ALTER TABLE anomalies ADD COLUMN IF NOT EXISTS false_positive BOOLEAN DEFAULT FALSE",
                    "ALTER TABLE anomalies ADD COLUMN IF NOT EXISTS false_positive_at TIMESTAMP NULL",
                    "ALTER TABLE anomalies ADD COLUMN IF NOT EXISTS fp_source VARCHAR(20) NULL",
                    "ALTER TABLE anomalies ADD COLUMN IF NOT EXISTS window_es_ids TEXT NULL",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS is_approved BOOLEAN DEFAULT FALSE",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(20) DEFAULT 'analyst'",
                ):
                    try:
                        db.session.execute(text(ddl))
                    except Exception:
                        pass
                db.session.commit()
                print("[INFO] Esquema de BD atualizado com sucesso")
            except Exception as e:
                db.session.rollback()
                print(f"[WARNING] Não foi possível garantir alteração de colunas: {e}")
            
            #create_test_anomalies()
            try:
                ensure_model(LLM_MODEL)
                ensure_model(LLM_MODEL_LIGHT)
            except Exception as e:
                print(f"[WARNING] Erro carregando modelos: {e}")
            
            # Garante que existe um utilizador admin aprovado
            try:
                user = User.query.filter_by(username="admin").first() or User.query.get(1)
                if not user:
                    user = User(username="admin", email="admin@example.com", is_approved=True, role="admin")
                    user.set_password("admin123")
                    db.session.add(user)
                    db.session.commit()
                    print(f"[INFO] Utilizador admin criado com id={user.id}")
                else:
                    user.is_approved = True
                    user.role = "admin"
                    db.session.commit()
                    print(f"[INFO] Utilizador admin garantido e aprovado com id={user.id}")
            except Exception as e:
                print(f"[WARNING] Erro ao processar user admin: {e}")
        except Exception as e:
            print(f"[WARNING] Erro ao inicializar BD: {e}")
            print("[INFO] Continuando sem BD (modo degradado)")

        # Criar investigação associada às primeiras 3 anomalias
        try:
            anomaly_ids = [a.id for a in Anomaly.query.limit(3).all()]
        except Exception as e:
            print(f"[WARNING] Erro ao consultar anomalias: {e}")
            anomaly_ids = []
        #investigation = create_investigation(
        #    description="Análise aprofundada de padrões anómalos vindos do cluster ES.",
        #    anomaly_ids=anomaly_ids,
        #    responsible_id=1  # opcional, ID do user responsável
        #)

        #print(investigation)
        #print(investigation.anomalies)  # lista de anomalias ligadas

    # create_fake_winlogs()
    # Scheduler para deteção automática
    scheduler = BackgroundScheduler()

    # Envolve a chamada no app_context para não perder o contexto
    def job_wrapper():
        with app.app_context():
            #detect_and_create_anomalies()
            pass # Placeholder para a função real

    # scheduler.add_job(job_wrapper, 'interval', minutes=5, id='detect_anomalies', replace_existing=False, max_instances=1, next_run_time=datetime.now() + timedelta(seconds=10))
    # scheduler.start() # Descomente para ativar o scheduler

    # Iniciar anomaly service daemon en thread separado
  #  start_anomaly_service_daemon()

    # MCP server (ferramentas ES/Chroma) arranca automaticamente com a app
    start_mcp_server_if_needed()

    return app
