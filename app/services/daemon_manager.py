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

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
ENV_PATH = PROJECT_ROOT / "app" / ".env"
LOG_DIR = PROJECT_ROOT / "metrics"

# ==============================================================================
# PARÂMETROS EDITÁVEIS NA INTERFACE (whitelist com explicações em PT-PT simples)
# ==============================================================================
ENV_PARAMS = [
    {
        "key": "SOC_MIN_PIVOTS",
        "label": "Pesquisas mínimas do investigador",
        "tipo": "int",
        "default": "1",
        "help": "Número mínimo de pesquisas no Elasticsearch que a IA investigadora "
                "é obrigada a fazer antes de entregar o relatório. Com 0, a IA decide "
                "sozinha (e na prática nunca pesquisa); com 1, é forçada a procurar "
                "evidência de correlação — recomendado.",
    },
    {
        "key": "LLM_MAX_ROUNDS",
        "label": "Rondas máximas de investigação",
        "tipo": "int",
        "default": "6",
        "help": "Quantas vezes, no máximo, a IA investigadora pode voltar a pesquisar "
                "antes de ser obrigada a concluir. Mais rondas = investigações "
                "potencialmente mais profundas, mas mais lentas.",
    },
    {
        "key": "LLM_NUM_CTX",
        "label": "Memória de contexto da IA investigadora (tokens)",
        "tipo": "int",
        "default": "32768",
        "help": "Quanta informação a IA consegue 'ter presente' ao mesmo tempo durante "
                "uma investigação. Valores maiores permitem mais evidência em memória, "
                "mas gastam mais memória da placa gráfica. 32768 é o valor validado.",
    },
    {
        "key": "LLM_TEMPERATURE",
        "label": "Criatividade da IA investigadora",
        "tipo": "float",
        "default": "0.7",
        "help": "Controla o quão variadas são as respostas da IA (0 = sempre igual, "
                "1 = mais variada). Atenção: 0.0 está desaconselhado — provoca loops "
                "de repetição com o modo de raciocínio ativo. Validado: 0.7.",
    },
    {
        "key": "LLM_THINK",
        "label": "Modo de raciocínio (thinking)",
        "tipo": "bool",
        "default": "true",
        "help": "Quando ativo, a IA investigadora 'pensa' internamente antes de "
                "responder, o que melhora a qualidade das investigações. Desligar "
                "torna as respostas mais rápidas mas menos fundamentadas.",
    },
    {
        "key": "LMD_WINDOW_OVERLAP",
        "label": "Sobreposição entre janelas de logs",
        "tipo": "str",
        "default": "0",
        "help": "Quantos logs cada janela de análise partilha com a anterior (número, "
                "ex.: 64, ou percentagem, ex.: 25%). Com 0, as janelas não se sobrepõem. "
                "Sobreposição ajuda a apanhar ataques cortados na fronteira entre "
                "janelas, mas cria mais janelas para analisar (mais trabalho).",
    },
    {
        "key": "RCA_DRAIN_ON_EXIT",
        "label": "Terminar investigações pendentes ao desligar",
        "tipo": "bool",
        "bool_style": "num",  # o daemon compara com == "1" — gravar 1/0
        "default": "0",
        "help": "Ao desligar o daemon, esperar que as investigações em fila terminem "
                "(ligado) ou descartá-las imediatamente (desligado). Ligar em sessões "
                "de teste curtas para não perder investigações nas estatísticas.",
    },
    {
        "key": "LLM_MODEL",
        "label": "Modelo de IA do investigador (RCA)",
        "tipo": "str",
        "default": "gemma4:26b",
        "help": "Modelo do Ollama usado para investigar as anomalias e escrever os "
                "relatórios forenses. Tem de estar instalado no Ollama. O validado "
                "é o gemma4:26b (~18 GB de memória gráfica).",
    },
    {
        "key": "CHAT_LLM_MODEL",
        "label": "Modelo de IA do chat da web",
        "tipo": "str",
        "default": "qwen2.5:32b",
        "help": "Modelo do Ollama usado apenas no chat/assistente da interface web. "
                "É independente do investigador — mudar aqui não afeta as investigações.",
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
        if self.ativo():
            assert self.proc and self.iniciado_em
            return {
                "ativo": True,
                "pid": self.proc.pid,
                "uptime_s": int(time.time() - self.iniciado_em),
                "log": str(self.log_path) if self.log_path else None,
            }
        codigo = self.proc.poll() if self.proc else None
        return {
            "ativo": False,
            "ultimo_exit_code": codigo,
            "log": str(self.log_path) if self.log_path else None,
        }

    def iniciar(self) -> tuple[bool, str]:
        if self.ativo():
            return False, "O daemon já está a correr (gerido pela web)."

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
        return True, f"Daemon arrancado (PID {self.proc.pid}). Log: {self.log_path.name}"

    def parar(self, timeout_s: int | None = None) -> tuple[bool, str]:
        if not self.ativo():
            return False, "O daemon não está a correr (ou não foi arrancado pela web)."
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
            if self.stop_file is not None and self.stop_file.exists():
                try:
                    self.stop_file.unlink()
                except Exception:
                    pass

    def tail_log(self, n_linhas: int = 60) -> str:
        if not self.log_path or not self.log_path.exists():
            return ""
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                return "".join(fh.readlines()[-n_linhas:])
        except Exception as e:
            return f"(erro a ler o log: {e})"


GESTOR = _GestorDaemon()
