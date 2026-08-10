"""
daemon_manager.py
=================
Gestão do daemon de deteção (anomaly_service.py) e do ficheiro .env a partir
da interface web (página Configurações).

- O daemon é lançado como subprocesso próprio (não thread) para que possa ser
  parado sem derrubar o Flask e para que o resumo do auditor seja produzido no
  shutdown (CTRL_BREAK_EVENT → SIGBREAK → KeyboardInterrupt no daemon).
- O .env é editado preservando o template comentado: valores ativos são
  substituídos in-place; chaves novas entram numa secção própria no fim.
  Escrita SEMPRE em UTF-8 sem BOM (o dotenv lê BOM como chave fantasma).
"""

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
ENV_PATH = PROJECT_ROOT / "app" / ".env"
LOG_DIR = PROJECT_ROOT / "logs" / "daemon"

# Estado persistido em disco: o objeto _GestorDaemon vive na memória do Flask,
# por isso um Ctrl+C na API perde a referência ao subprocesso — que continua
# vivo (foi lançado em CREATE_NEW_PROCESS_GROUP). Sem isto, a página volta a
# dizer "Parado" e deixa arrancar um segundo daemon: foi assim que se
# acumularam 4 daemons em 2026-07-23, cada um com ~6,4 GB de VRAM, empurrando
# a gemma para RAM partilhada (0,9 tok/s em vez de 187).
STATE_PATH = LOG_DIR / "daemon_state.json"
DAEMON_SCRIPT = "anomaly_service.py"

# ==============================================================================
# PARÂMETROS EDITÁVEIS NA INTERFACE (whitelist com explicações em PT-PT simples)
# ==============================================================================
ENV_PARAMS = [
    # --- INFRAESTRUTURA ---
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "DATABASE_URL",
        "label": "URL de Ligação à Base de Dados PostgreSQL",
        "tipo": "str",
        "default": "postgresql://focuspa:123456@localhost:5433/focus_db",
        "help": "Endereço de ligação SQLAlchemy ao servidor PostgreSQL onde são guardadas as anomalias, auditorias e definições.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "SECRET_KEY",
        "label": "Chave Secreta do Flask (Sessão)",
        "tipo": "str",
        "default": "dev",
        "help": "Chave de assinatura criptográfica para garantir a segurança dos cookies e sessões de utilizador na interface web.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "ELASTICSEARCH_URL",
        "label": "URL do Servidor Elasticsearch",
        "tipo": "str",
        "default": "http://localhost:9200",
        "help": "Endpoint HTTP do servidor Elasticsearch que armazena os eventos e a telemetria bruta do Windows Sysmon.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "ELASTICSEARCH_INDEX",
        "label": "Nome do Índice no Elasticsearch",
        "tipo": "str",
        "default": "lmd-windows-logs-raw",
        "help": "Índice (ou alias) consumido pelo daemon e pelas pesquisas do investigador para extrair os registos de logs.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "CHROMA_HOST",
        "label": "Host da BD Vetorial ChromaDB",
        "tipo": "str",
        "default": "localhost",
        "help": "Endereço onde a base de dados vetorial ChromaDB está alojada para recuperação de normas e políticas.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "CHROMA_PORT",
        "label": "Porta do ChromaDB",
        "tipo": "int",
        "default": "8000",
        "help": "Porta de comunicação TCP do serviço ChromaDB.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "LLM_URL",
        "label": "URL do Servidor Ollama",
        "tipo": "str",
        "default": "http://localhost:11434",
        "help": "Endpoint da API local do Ollama responsável por executar a inferência dos modelos de Inteligência Artificial.",
    },
    {
        "category": "Infraestrutura & Conexões",
        "category_icon": "fa-server",
        "key": "MCP_URL",
        "label": "URL do Servidor de Ferramentas MCP",
        "tipo": "str",
        "default": "http://localhost:9400/mcp",
        "help": "Endpoint HTTP do servidor de ferramentas agenticas MCP (Model Context Protocol).",
    },

    # --- MODELOS IA ---
    {
        "category": "Modelos de IA (Ollama & Embeddings)",
        "category_icon": "fa-brain",
        "key": "LLM_MODEL",
        "label": "Modelo Principal do Investigador RCA",
        "tipo": "str",
        "default": "gemma4:26b",
        "help": "Modelo do Ollama encarregue de analisar anomalias e redigir o relatório forense. Requerido: gemma4:26b.",
    },
    {
        "category": "Modelos de IA (Ollama & Embeddings)",
        "category_icon": "fa-brain",
        "key": "LLM_MODEL_LIGHT",
        "label": "Modelo Auxiliar / Leve",
        "tipo": "str",
        "default": "qwen2.5:1.5b",
        "help": "Modelo compacto para tarefas de processamento rápido e reformulação de pesquisas.",
    },
    {
        "category": "Modelos de IA (Ollama & Embeddings)",
        "category_icon": "fa-brain",
        "key": "CHAT_LLM_MODEL",
        "label": "Modelo do Assistente de Chat Web",
        "tipo": "str",
        "default": "gemma4:26b",
        "help": "Modelo do Ollama utilizado no assistente de conversa da web. Pode ser alterado independentemente do RCA.",
    },
    {
        "category": "Modelos de IA (Ollama & Embeddings)",
        "category_icon": "fa-brain",
        "key": "EMBED_MODEL",
        "label": "Modelo de Embeddings Vetoriais",
        "tipo": "str",
        "default": "sentence-transformers/all-MiniLM-L6-v2",
        "help": "Modelo HuggingFace utilizado para converter texto de políticas em vetores densos no ChromaDB.",
    },

    # --- INVESTIGADOR RCA ---
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "SOC_MIN_PIVOTS",
        "label": "Pesquisas Mínimas Obrigatorias",
        "tipo": "int",
        "default": "1",
        "help": "Número mínimo de pesquisas no Elasticsearch que a IA investigadora é obrigada a fazer antes de emitir o relatório.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_MAX_ROUNDS",
        "label": "Rondas Máximas de Investigação",
        "tipo": "int",
        "default": "6",
        "help": "Número máximo de rondas agenticas de pesquisa por anomalia antes da conclusão forçada do relatório.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_NUM_CTX",
        "label": "Janela de Contexto (Tokens)",
        "tipo": "int",
        "default": "32768",
        "help": "Quantidade máxima de tokens em memória durante a investigação (ex.: 32768 ou 49152).",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_TEMPERATURE",
        "label": "Criatividade (Temperature)",
        "tipo": "float",
        "default": "0.7",
        "help": "Grau de variabilidade nas respostas. Nota: 0.0 é desaconselhado com modo de raciocínio (thinking) ativo.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_THINK",
        "label": "Modo de Raciocínio (Thinking)",
        "tipo": "bool",
        "default": "true",
        "help": "Ativa o raciocínio interno profundo do modelo antes da resposta final.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_TOP_P",
        "label": "Amostragem Nucleus (Top P)",
        "tipo": "float",
        "default": "0.95",
        "help": "Limiar de probabilidade acumulada para escolha dos tokens nas respostas da IA.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_TOP_K",
        "label": "Amostragem Top K",
        "tipo": "int",
        "default": "64",
        "help": "Número de tokens candidatos mais prováveis considerados a cada geração.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "LLM_REPEAT_PENALTY",
        "label": "Penalização de Repetição",
        "tipo": "float",
        "default": "1.2",
        "help": "Factor de penalização contra frases ou expressões repetitivas.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "MCP_TOOL_RESULT_MAX_CHARS",
        "label": "Tamanho Máximo do Resultado de Ferramenta",
        "tipo": "int",
        "default": "6000",
        "help": "Limite de caracteres para truncar resultados longos de pesquisas de ferramentas MCP.",
    },
    {
        "category": "Investigador Forense SOC (RCA Agentico)",
        "category_icon": "fa-user-ninja",
        "key": "CTX_BUDGET_RATIO",
        "label": "Proporção de Orçamento de Contexto",
        "tipo": "float",
        "default": "0.80",
        "help": "Percentagem da janela de contexto atingida a partir da qual o agente deve encerrar a pesquisa e concluir.",
    },

    # --- DAEMON DE DETEÇÃO ---
    {
        "category": "Daemon de Deteção de Anomalias",
        "category_icon": "fa-shield-halved",
        "key": "ANOMALY_SCAN_INTERVAL_MINUTES",
        "label": "Intervalo entre Ciclos de Deteção (minutos)",
        "tipo": "int",
        "default": "5",
        "help": "Tempo de espera do daemon entre ciclos: quantos minutos aguarda antes de ir buscar o próximo lote de logs e correr a deteção. Padrão 5. Valores mais baixos = deteção mais frequente e mais carga.",
    },
    {
        "category": "Daemon de Deteção de Anomalias",
        "category_icon": "fa-shield-halved",
        "key": "LMD_WINDOW_OVERLAP",
        "label": "Sobreposição entre Janelas de Logs",
        "tipo": "str",
        "default": "0",
        "help": "Logs partilhados entre janelas consecutivas do mesmo host (ex.: 64 ou 25%). Evita ataques cortados nas margens.",
    },
    {
        "category": "Daemon de Deteção de Anomalias",
        "category_icon": "fa-shield-halved",
        "key": "RCA_DRAIN_ON_EXIT",
        "label": "Processar Fila Pendente ao Desligar",
        "tipo": "bool",
        "bool_style": "num",
        "default": "0",
        "help": "1 = Ao desligar o daemon, aguarda o fim das investigações na fila; 0 = encerra imediatamente.",
    },
    {
        "category": "Daemon de Deteção de Anomalias",
        "category_icon": "fa-shield-halved",
        "key": "RCA_SKIP_JANELAS_REPETIDAS",
        "label": "Não Repetir Investigações da Mesma Janela",
        "tipo": "bool",
        "bool_style": "num",
        "default": "0",
        "help": (
            "1 = Salta a investigação quando a janela já foi investigada antes (identidade "
            "pelo conjunto de IDs dos eventos no Elasticsearch, não pelo texto, para que "
            "logs iguais por coincidência não sejam confundidos). Poupa muitos recursos: "
            "medido em 2026-07-27, 80% das investigações eram repetições de conteúdo já "
            "analisado. O salto NÃO se aplica se o modelo, o prompt ou os parâmetros de "
            "investigação tiverem mudado — nesse caso a janela é reanalisada, porque o "
            "resultado seria diferente. 0 = investiga sempre (útil para avaliar a "
            "estabilidade do investigador com o mesmo conteúdo)."
        ),
    },

    # --- CHAT RAG & POLÍTICAS ---
    {
        "category": "Chat RAG & Políticas de Segurança",
        "category_icon": "fa-comments",
        "key": "CHAT_MAX_ROUNDS",
        "label": "Rondas Máximas do Chat",
        "tipo": "int",
        "default": "4",
        "help": "Limite de interações preservadas na memória de conversação do assistente RAG.",
    },
    {
        "category": "Chat RAG & Políticas de Segurança",
        "category_icon": "fa-comments",
        "key": "CHAT_NUM_CTX",
        "label": "Janela de Contexto do Chat (Tokens)",
        "tipo": "int",
        "default": "16384",
        "help": "Tamanho da memória de contexto para o assistente conversacional da web.",
    },
    {
        "category": "Chat RAG & Políticas de Segurança",
        "category_icon": "fa-comments",
        "key": "RAG_ES_LOG_LIMIT",
        "label": "Limite de Logs ES no Contexto RAG",
        "tipo": "int",
        "default": "20",
        "help": "Número máximo de logs do Elasticsearch injetados no prompt do assistente a cada pergunta.",
    },
    {
        "category": "Chat RAG & Políticas de Segurança",
        "category_icon": "fa-comments",
        "key": "RAG_CHROMA_LIMIT",
        "label": "Limite de Fragmentos de Políticas ChromaDB",
        "tipo": "int",
        "default": "5",
        "help": "Número de excertos de normas de conformidade injetados no contexto do RAG.",
    },
    {
        "category": "Chat RAG & Políticas de Segurança",
        "category_icon": "fa-comments",
        "key": "USE_HYDE",
        "label": "Pesquisa Hipotética HyDE",
        "tipo": "bool",
        "default": "false",
        "help": "Ativa a geração prévia de uma resposta hipotética para enriquecer a pesquisa vetorial.",
    },
    {
        "category": "Chat RAG & Políticas de Segurança",
        "category_icon": "fa-comments",
        "key": "USE_SIGN",
        "label": "Extração de Assinaturas de Políticas",
        "tipo": "bool",
        "default": "false",
        "help": "Ativa o extrator de assinaturas e regras formais a partir dos documentos de política.",
    },

    # --- MÉTRICAS ---
    {
        "category": "Métricas & Auditoria",
        "category_icon": "fa-chart-line",
        "key": "LLM_METRICS_CSV_PATH",
        "label": "Caminho do Ficheiro de Métricas CSV",
        "tipo": "str",
        "default": "logs/llm_metrics.csv",
        "help": "Ficheiro onde são guardadas as métricas de tokens, latência e desempenho dos modelos LLM.",
    },
]

_PARAM_KEYS = {p["key"] for p in ENV_PARAMS}
_SECCAO_WEB = "# --- Valores definidos pela interface web (sobrepõem os acima) ---"


# ==============================================================================
# .ENV — leitura e escrita segura
# ==============================================================================

def ler_env() -> dict:
    """Valores ativos (não comentados) do .env. Última ocorrência ganha."""
    valores: dict = {}
    if not ENV_PATH.exists():
        return valores
    texto = ENV_PATH.read_text(encoding="utf-8-sig")
    for linha in texto.splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#") or "=" not in linha:
            continue
        chave, _, valor = linha.partition("=")
        valores[chave.strip()] = valor.split("#")[0].strip() if "#" in valor else valor.strip()
    return valores


def _validar(param: dict, valor: str) -> str | None:
    """Devolve mensagem de erro ou None se o valor for válido."""
    v = valor.strip()
    if v == "":
        return "valor vazio"
    tipo = param["tipo"]
    try:
        if tipo == "int":
            int(v)
        elif tipo == "float":
            float(v)
        elif tipo == "bool":
            if v.lower() not in ("0", "1", "true", "false", "yes", "no"):
                return "usa true/false ou 1/0"
    except ValueError:
        return f"'{v}' não é um {tipo} válido"
    if param["key"] == "LMD_WINDOW_OVERLAP":
        if not re.fullmatch(r"\d+%?", v):
            return "usa um número (ex.: 64) ou percentagem (ex.: 25%)"
    if param["key"] == "LLM_TEMPERATURE" and float(v) == 0.0:
        return "0.0 é desaconselhado (loops de repetição com thinking ativo)"
    return None


def gravar_env(novos: dict) -> tuple[bool, str]:
    """Atualiza as chaves whitelisted no .env, preservando o resto do ficheiro."""
    erros = []
    aplicar = {}
    for param in ENV_PARAMS:
        chave = param["key"]
        if chave not in novos:
            continue
        valor = str(novos[chave]).strip()
        erro = _validar(param, valor)
        if erro:
            erros.append(f"{param['label']}: {erro}")
        else:
            # Canoniza booleanos conforme o consumidor: RCA_DRAIN_ON_EXIT é
            # comparado com "1" no daemon; LLM_THINK aceita "true"/"false".
            if param["tipo"] == "bool":
                ligado = valor.lower() in ("1", "true", "yes")
                if param.get("bool_style") == "num":
                    valor = "1" if ligado else "0"
                else:
                    valor = "true" if ligado else "false"
            aplicar[chave] = valor
    if erros:
        return False, "; ".join(erros)
    if not aplicar:
        return False, "nenhum parâmetro reconhecido"

    texto = ENV_PATH.read_text(encoding="utf-8-sig") if ENV_PATH.exists() else ""
    linhas = texto.splitlines()

    restantes = dict(aplicar)
    for i, linha in enumerate(linhas):
        s = linha.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        chave = s.partition("=")[0].strip()
        if chave in restantes:
            linhas[i] = f"{chave}={restantes.pop(chave)}"

    if restantes:
        if _SECCAO_WEB not in linhas:
            linhas.append("")
            linhas.append(_SECCAO_WEB)
        for chave, valor in restantes.items():
            linhas.append(f"{chave}={valor}")

    # UTF-8 SEM BOM (armadilha conhecida do dotenv no Windows)
    ENV_PATH.write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return True, f"{len(aplicar)} parâmetro(s) gravado(s)"


# ==============================================================================
# DETEÇÃO DE DAEMONS JÁ EM EXECUÇÃO (inclui órfãos de sessões anteriores)
# ==============================================================================

def _ler_estado_disco() -> dict:
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _gravar_estado_disco(dados: dict | None) -> None:
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if dados is None:
            STATE_PATH.unlink(missing_ok=True)
        else:
            STATE_PATH.write_text(json.dumps(dados, indent=2), encoding="utf-8")
    except Exception:
        pass  # nunca deixar o estado em disco derrubar o arranque/paragem


def vram_livre_mb() -> int | None:
    """VRAM livre segundo o nvidia-smi. None se não houver GPU/driver."""
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=5,
        )
        return int(out.stdout.strip().splitlines()[0])
    except Exception:
        return None


def _stopfile_do_processo(proc) -> str | None:
    """Lê FOCUSPA_DAEMON_STOPFILE do ambiente do processo alvo.

    Permite parar graciosamente (com resumo do auditor) um daemon lançado por
    uma instância anterior do Flask, cujo caminho de sentinela já não está na
    nossa memória. Em processos lançados à mão na consola não existe.
    """
    try:
        return (proc.environ() or {}).get("FOCUSPA_DAEMON_STOPFILE") or None
    except Exception:
        return None  # acesso negado / processo já morto


def detetar_daemons() -> list[dict]:
    """Todos os processos a correr anomaly_service.py, venham de onde vierem.

    Cobre os três casos observados: lançados pela web nesta sessão, lançados
    pela web numa sessão anterior (órfãos de um Ctrl+C no Flask) e lançados à
    mão na consola/IDE — estes últimos nunca apareceram na página.
    """
    try:
        import psutil
    except ImportError:
        return []

    estado = _ler_estado_disco()
    pid_web = estado.get("pid")
    encontrados = []
    for proc in psutil.process_iter(["pid", "name", "cmdline", "create_time"]):
        try:
            cmdline = proc.info.get("cmdline") or []
            if not any(DAEMON_SCRIPT in str(arg) for arg in cmdline):
                continue
            if proc.pid == os.getpid():
                continue
            criado = proc.info.get("create_time") or 0
            stopfile = _stopfile_do_processo(proc)
            encontrados.append({
                "pid": proc.pid,
                "uptime_s": int(time.time() - criado) if criado else None,
                "iniciado_em": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(criado)) if criado else None,
                "ram_mb": int(proc.memory_info().rss / (1024 * 1024)),
                "origem": "web" if proc.pid == pid_web else ("web (sessão anterior)" if stopfile else "consola/IDE"),
                "paragem_graciosa": bool(stopfile),
                "log": estado.get("log") if proc.pid == pid_web else None,
            })
        except Exception:
            continue  # processo morreu a meio da varredura, ou sem permissões
    return sorted(encontrados, key=lambda d: d["pid"])


def parar_pid(pid: int, timeout_s: int = 180) -> tuple[bool, str]:
    """Pára um daemon pelo PID, mesmo que não tenha sido arrancado por nós.

    Preferência pela paragem graciosa (ficheiro-sentinela → KeyboardInterrupt →
    resumo do auditor no log). Sem sentinela — caso dos daemons lançados à mão
    — só resta terminar, e a sessão fica sem resumo.
    """
    try:
        import psutil
    except ImportError:
        return False, "psutil não está instalado — não é possível gerir daemons externos."

    if pid <= 0:
        return False, "PID inválido."  # pid 0 em CTRL_BREAK atingiria o próprio Flask
    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        _limpar_estado_se_for(pid)
        return True, f"O daemon (PID {pid}) já não estava a correr."

    if not any(DAEMON_SCRIPT in str(a) for a in (proc.cmdline() or [])):
        return False, f"O PID {pid} não é um daemon de deteção — recusado por segurança."

    stopfile = _stopfile_do_processo(proc)
    gracioso = False
    if stopfile:
        try:
            Path(stopfile).parent.mkdir(parents=True, exist_ok=True)
            Path(stopfile).write_text("stop", encoding="utf-8")
            gracioso = True
        except Exception:
            pass

    try:
        proc.wait(timeout=timeout_s if gracioso else 5)
        msg = ("Daemon parado graciosamente (resumo do auditor no log)."
               if gracioso else f"Daemon (PID {pid}) terminado.")
    except psutil.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except psutil.TimeoutExpired:
            proc.kill()
        msg = (f"O daemon (PID {pid}) não respondeu ao pedido de paragem — "
               "terminado à força (sessão sem resumo do auditor).")
    finally:
        if stopfile:
            try:
                Path(stopfile).unlink(missing_ok=True)
            except Exception:
                pass

    _limpar_estado_se_for(pid)
    livre = vram_livre_mb()
    if livre is not None:
        msg += f" VRAM livre agora: {livre} MB."
    return True, msg


def _limpar_estado_se_for(pid: int) -> None:
    if _ler_estado_disco().get("pid") == pid:
        _gravar_estado_disco(None)


# ==============================================================================
# DAEMON — arranque/paragem como subprocesso
# ==============================================================================

class _GestorDaemon:
    def __init__(self) -> None:
        self.proc: subprocess.Popen | None = None
        self.log_path: Path | None = None
        self.stop_file: Path | None = None
        self.iniciado_em: float | None = None

    def ativo(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def estado(self) -> dict:
        """Estado do daemon, reconciliado com o que está mesmo a correr no SO.

        Não basta olhar para self.proc: após um Ctrl+C no Flask essa referência
        desaparece mas o processo sobrevive. A varredura é a fonte de verdade.
        """
        vivos = detetar_daemons()
        if self.ativo():
            assert self.proc and self.iniciado_em
            base = {
                "ativo": True,
                "pid": self.proc.pid,
                "uptime_s": int(time.time() - self.iniciado_em),
                "log": str(self.log_path) if self.log_path else None,
            }
        elif vivos:
            # Órfão: não fomos nós que o lançámos (ou perdemos a referência),
            # mas está a correr — mostrar como ativo em vez de convidar a
            # arrancar um segundo.
            principal = vivos[0]
            base = {
                "ativo": True,
                "adotado": True,
                "pid": principal["pid"],
                "uptime_s": principal["uptime_s"],
                "log": principal.get("log"),
            }
        else:
            base = {
                "ativo": False,
                "ultimo_exit_code": self.proc.poll() if self.proc else None,
                "log": str(self.log_path) if self.log_path else None,
            }
        base["daemons"] = vivos
        base["n_daemons"] = len(vivos)
        base["vram_livre_mb"] = vram_livre_mb()
        return base

    def iniciar(self, forcar: bool = False) -> tuple[bool, str]:
        if self.ativo():
            return False, "O daemon já está a correr (gerido pela web)."

        # Guarda de instância única: cada daemon carrega o LogLLM (~6,4 GB de
        # VRAM). Um segundo em paralelo esgota a GPU e faz o WDDM derramar os
        # pesos da gemma para RAM partilhada — o RCA passa de ~26 s para ~89
        # min por investigação, sem UM único erro no log (medido 2026-07-23).
        if not forcar:
            vivos = detetar_daemons()
            if vivos:
                desc = "; ".join(
                    f"PID {d['pid']} ({d['origem']}, desde {d['iniciado_em']})" for d in vivos
                )
                return False, (
                    f"Já está {len(vivos)} daemon(s) de deteção a correr: {desc}. "
                    "Desliga-o antes de arrancar outro — dois daemons em simultâneo "
                    "esgotam a VRAM e degradam o RCA em silêncio."
                )

        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.log_path = LOG_DIR / f"daemon_web_{time.strftime('%Y%m%d_%H%M%S')}.log"
        log_file = open(self.log_path, "a", encoding="utf-8")

        # Ambiente: re-lê o .env AGORA para que edições feitas na página
        # entrem em vigor neste arranque (o Flask carregou o .env antigo).
        env = dict(os.environ)
        env.update(ler_env())
        env["PYTHONPATH"] = str(PROJECT_ROOT)
        env["PYTHONUTF8"] = "1"
        env["KMP_DUPLICATE_LIB_OK"] = "TRUE"

        # Paragem por ficheiro-sentinela: os sinais de consola (CTRL_BREAK) não
        # são entregues quando o Flask corre sem consola — o daemon verifica
        # este ficheiro na espera entre ciclos e faz o shutdown gracioso.
        self.stop_file = LOG_DIR / f"daemon_web_stop_{time.strftime('%Y%m%d_%H%M%S')}.flag"
        if self.stop_file.exists():
            self.stop_file.unlink()
        env["FOCUSPA_DAEMON_STOPFILE"] = str(self.stop_file)

        try:
            self.proc = subprocess.Popen(
                [sys.executable, str(PROJECT_ROOT / "app" / "services" / "anomaly_service.py")],
                cwd=str(PROJECT_ROOT),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
            )
        except Exception as e:
            return False, f"Falha no arranque: {e}"

        self.iniciado_em = time.time()
        _gravar_estado_disco({
            "pid": self.proc.pid,
            "log": str(self.log_path),
            "stopfile": str(self.stop_file),
            "iniciado_em": self.iniciado_em,
        })
        return True, f"Daemon arrancado (PID {self.proc.pid}). Log: {self.log_path.name}"

    def parar(self, timeout_s: int | None = None) -> tuple[bool, str]:
        if not self.ativo():
            # Pode ser um órfão de uma sessão anterior do Flask: a referência
            # em memória perdeu-se, mas o processo continua vivo.
            vivos = detetar_daemons()
            if vivos:
                return parar_pid(vivos[0]["pid"])
            _gravar_estado_disco(None)
            return False, "O daemon não está a correr."
        assert self.proc

        if timeout_s is None:
            # Com drenagem ativa, o shutdown espera pelas investigações em
            # fila (~26 s cada) — dar folga antes de terminar à força.
            drain = ler_env().get("RCA_DRAIN_ON_EXIT", "0") == "1"
            timeout_s = 600 if drain else 120

        # 1) Ficheiro-sentinela (funciona sem consola); 2) CTRL_BREAK como
        # reforço quando há consola partilhada. O daemon converte ambos em
        # KeyboardInterrupt → drenagem/descarte da fila + resumo do auditor.
        if self.stop_file is not None:
            try:
                self.stop_file.write_text("stop", encoding="utf-8")
            except Exception:
                pass
        try:
            self.proc.send_signal(signal.CTRL_BREAK_EVENT)
        except Exception:
            pass

        try:
            self.proc.wait(timeout=timeout_s)
            return True, "Daemon parado graciosamente (resumo do auditor no log)."
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            return True, "Daemon não respondeu dentro do prazo — terminado à força."
        finally:
            _gravar_estado_disco(None)
            if self.stop_file is not None and self.stop_file.exists():
                try:
                    self.stop_file.unlink()
                except Exception:
                    pass

    def tail_log(self, n_linhas: int = 60) -> str:
        # Após um reinício do Flask não temos log_path em memória; usar o que
        # ficou registado em disco pelo arranque anterior.
        if not self.log_path:
            registado = _ler_estado_disco().get("log")
            if registado:
                self.log_path = Path(registado)
        if not self.log_path or not self.log_path.exists():
            return ""
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                return "".join(fh.readlines()[-n_linhas:])
        except Exception as e:
            return f"(erro a ler o log: {e})"


GESTOR = _GestorDaemon()
