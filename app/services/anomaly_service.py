import asyncio
import json
import os
import re
import time
import sys
import torch
import importlib.util
import tempfile
from queue import Queue
import pandas as pd
from pathlib import Path
from torch.utils.data import DataLoader
from app import app  # Instância do Flask
from app.model import Anomaly, db
from app.controllers.investigation_controller import auto_create_investigation
from app.controllers.anomaly_controller import create_anomaly_core, extract_log_metadata
from app.utils.policy import build_policy_context_for_investigation
from app.services.soc_investigator import (
    LLM_MODEL,
    construir_prompt_investigacao,
    executar_investigacao_mcp,
    pos_processar_resposta,
)
from app.services.audit_stats import AuditoriaGlobal

# Acumulador global de métricas da sessão (resumo impresso no Ctrl+C)
AUDITOR = AuditoriaGlobal()

# ======================================================================
# HOTFIX: Transformers compatibility on Windows
# ======================================================================
if not hasattr(torch, "float8_e8m0fnu"):
    setattr(torch, "float8_e8m0fnu", torch.float32)

os.environ["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"

# ==========================================
# 1. CONFIGURAÇÕES GLOBAIS
# ==========================================
PROJECT_ROOT = Path(__file__).parent.parent.parent
# LLM_MODEL, LLM_URL, MCP_URL e num_ctx são geridos em soc_investigator.py
# (sobreponíveis por variáveis de ambiente).

Bert_path = str((PROJECT_ROOT / "bert-base-uncased").as_posix())
Llama_path = str((PROJECT_ROOT / "Meta-Llama-3-8B").as_posix())
dataset_name = 'LMD' # Atualizado
ft_path = str((PROJECT_ROOT / "app" / "windows_dataset" / "resultados_lmd_final").resolve().as_posix()) # Rota atualizada

device = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")
max_content_len = 100
max_seq_len = 128
batch_size = 4

INTERVALO_MINUTOS = int(os.environ.get("ANOMALY_SCAN_INTERVAL_MINUTES", "5"))
INDEX_NAME = "lmd-windows-logs-raw" # Índice de logs crus atualizado

sys.path.insert(0, str(PROJECT_ROOT))
logllm_path = str(PROJECT_ROOT / "app" / "LogLLM")
if logllm_path not in sys.path:
    sys.path.insert(0, logllm_path)

import datetime

class TimestampedStream:
    """Wrapper para sys.stdout/sys.stderr que prefixa cada linha com timestamp ISO [YYYY-MM-DD HH:MM:SS]."""
    def __init__(self, stream):
        self.stream = stream
        self.at_line_start = True

    def write(self, s):
        if not s:
            return 0
        now_str = datetime.datetime.now().strftime("[%Y-%m-%d %H:%M:%S]")
        out = []
        for line in str(s).splitlines(keepends=True):
            if self.at_line_start and line.strip():
                out.append(f"{now_str} {line}")
            else:
                out.append(line)
            self.at_line_start = line.endswith("\n")
        
        full_text = "".join(out)
        self.stream.write(full_text)
        self.stream.flush()
        return len(s)

    def flush(self):
        self.stream.flush()

    def fileno(self):
        return self.stream.fileno()

    def isatty(self):
        return getattr(self.stream, 'isatty', lambda: False)()

# Force line-buffered timestamped stdout/stderr for real-time daemon logs
base_stdout = open(sys.stdout.fileno(), mode='w', buffering=1, encoding='utf8', newline=None)
sys.stdout = TimestampedStream(base_stdout)
sys.stderr = TimestampedStream(base_stdout)

from model import LogLLM  # type: ignore
from customDataset import CustomDataset, CustomCollator  # type: ignore

# Import elastic functions directly
elastic_path = PROJECT_ROOT / "app" / "services" / "elastic.py"
_spec = importlib.util.spec_from_file_location("elastic_module", elastic_path)
if _spec is None or _spec.loader is None:
    raise ImportError(f"Não foi possível carregar elastic.py a partir de {elastic_path}")
_elastic = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_elastic)

# Carrega a nova função LMD
get_recent_lmd_windows = getattr(_elastic, "get_recent_lmd_windows", None)

print(f"GPU: {torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU'}", flush=True)


# ==========================================
# 2. PONTE DE DADOS (Higienização em RAM)
# ==========================================

def mascarar_dados_sensiveis(texto):
    if not isinstance(texto, str): return texto
    texto = texto.strip()
    texto = re.sub(r'(?i)(c:\\users\\)[^\\]+', r'\1<USER>', texto)
    texto = re.sub(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', '<IP>', texto)
    texto = texto.replace('""', '"')
    return texto

def extrair_semantica_lmd_para_modelo(log_raw_dict: dict) -> str:
    partes = []
    ignorar = ['0', '0.0', 'nan', '-', 'none', 'unknown']

    evento = str(log_raw_dict.get('EventID', ''))
    if evento.lower() not in ignorar and evento != "":
        try: evento = str(int(float(evento)))
        except: pass
        partes.append(f"EventID {evento}")

    imagem = str(log_raw_dict.get('Image', ''))
    if imagem.lower() not in ignorar and imagem != "":
        partes.append(f"Image {mascarar_dados_sensiveis(imagem)}")

    cmd = str(log_raw_dict.get('CommandLine', ''))
    if cmd.lower() not in ignorar and cmd != "":
        partes.append(f"Cmd {mascarar_dados_sensiveis(cmd)}")

    target = str(log_raw_dict.get('TargetObject', ''))
    if target.lower() not in ignorar and target != "":
        partes.append(f"Target {mascarar_dados_sensiveis(target)}")

    ficheiro = str(log_raw_dict.get('TargetFilename', ''))
    if ficheiro.lower() not in ignorar and ficheiro != "":
        partes.append(f"File {mascarar_dados_sensiveis(ficheiro)}")

    if len(partes) > 1:
        return " | ".join(partes)
    return ""

def criar_csv_temporario(janelas: list) -> str:
    linhas = []
    for janela in janelas:
        logs_brutos_json = janela.get("logs", [])

        # Higienização on-the-fly exclusiva para a visão do modelo
        logs_limpos_para_modelo = [extrair_semantica_lmd_para_modelo(log) for log in logs_brutos_json]
        logs_limpos_para_modelo = [log for log in logs_limpos_para_modelo if len(log) > 5]

        conteudo_completo = ";-;".join(logs_limpos_para_modelo).strip()

        # A CORREÇÃO DE SEGURANÇA: Prevenir que pandas leia isto como NaN (float)
        if not conteudo_completo:
            conteudo_completo = "EventID 0 | Image Ignore | Cmd Ignore"

        linhas.append({"Label": 0, "Content": conteudo_completo})

    df = pd.DataFrame(linhas)
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w', encoding='utf-8')
    df.to_csv(temp_file.name, index=False)
    return temp_file.name


# ==========================================
# 3. INFERÊNCIA LOGLLM E AUDITORIA (Feedback Loop)
# ==========================================

def _log_mem_gpu(tag: str, reset_peak: bool = False) -> None:
    """Log de VRAM do LogLLM (torch), guardado por FOCUSPA_MEM_DEBUG=1.
    alloc = tensores vivos; reserved = retido pelo alocador do torch (aprox. o que o
    SO/nvidia-smi 've'); peak = pico desde o ultimo reset. Instrumentacao para separar
    o consumo do 1.º estagio — ver INSTRUCOES_GEMINI_RAM_VRAM.md."""
    if os.environ.get("FOCUSPA_MEM_DEBUG") != "1" or not torch.cuda.is_available():
        return
    torch.cuda.synchronize()
    alloc = torch.cuda.memory_allocated() / 1024 ** 2
    reserv = torch.cuda.memory_reserved() / 1024 ** 2
    peak = torch.cuda.max_memory_allocated() / 1024 ** 2
    print(f"[MEM][LogLLM][{tag}] alloc={alloc:.0f}MB reserved={reserv:.0f}MB peak={peak:.0f}MB", flush=True)
    if reset_peak:
        torch.cuda.reset_peak_memory_stats()


def inferir_anomalias(model, collator, janelas: list) -> list:
    temp_csv_path = criar_csv_temporario(janelas)

    try:
        dataset = CustomDataset(temp_csv_path, drop_duplicates=False)
        dataloader = DataLoader(
            dataset, batch_size=batch_size, collate_fn=collator,
            shuffle=False, drop_last=False, num_workers=0
        )

        model.eval()
        anomalias = []
        processed = 0

        # Variáveis de Tracking do Auditor
        verdadeiros_positivos = 0
        falsos_positivos = 0
        verdadeiros_negativos = 0
        falsos_negativos = 0
        # Estratificação por classe LMD (EoRS = Label 1; EoHT-only = só Label 2)
        vp_eors = fn_eors = vp_eoht = fn_eoht = 0

        _log_mem_gpu("deteccao-inicio", reset_peak=True)
        with torch.no_grad():
            for batch_i in dataloader:
                inputs = batch_i['inputs'].to(device)
                seq_positions = batch_i['seq_positions']

                outputs_ids = model(inputs, seq_positions)
                outputs = model.Llama_tokenizer.batch_decode(outputs_ids, skip_special_tokens=True)

                for j, text in enumerate(outputs):
                    janela = janelas[processed + j]
                    j_id = janela.get("window_id", f"win_{time.time()}")

                    # --- O AUDITOR ---
                    # Avalia a verdade absoluta da janela: se pelo menos UM log da janela tiver
                    # label de ataque, a janela inteira é um ataque real.
                    # LMD-2023 (Smiliotopoulos et al.): 0=Normal, 1=EoRS (Exploitation of
                    # Remote Services), 2=EoHT (Exploitation of Hashing Techniques).
                    # As classes 1 E 2 são ambas lateral movement — ambas contam como ataque.
                    logs_na_janela = janela.get("logs", [])
                    # Conta as duas classes de ataque em vez de parar no 1.º hit:
                    # a análise dos FN de 2026-07-09 mostrou que janelas apenas
                    # com Label 2 (EoHT ambiente: svchost/lsass rotineiros do
                    # período de ataque) são semanticamente indistinguíveis de
                    # benigno — auditar o RCA contra elas é estruturalmente
                    # injusto. Com as contagens no flight recorder, as métricas
                    # podem ser estratificadas por classe (ver analisar_rca_debug).
                    n_label1 = 0  # EoRS — lateral movement explícito
                    n_label2 = 0  # EoHT — atividade ambiente do ataque
                    for log in logs_na_janela:
                        # Adapta-se se o Elasticsearch devolver a label como int, float ou string
                        lbl = str(log.get('Label', log.get('label', '0'))).strip()
                        if lbl in ['1', '1.0', 'EoRS', 'Anomaly', 'anomalous']:
                            n_label1 += 1
                        elif lbl in ['2', '2.0', 'EoHT']:
                            n_label2 += 1
                    label_real = 1 if (n_label1 or n_label2) else 0

                    # Anexa a verdade à janela: permite ao RCA ser auditado
                    # (veredicto vs realidade) sem repetir esta lógica.
                    janela["label_real"] = label_real
                    janela["n_label1"] = n_label1
                    janela["n_label2"] = n_label2

                    match = re.search(r'normal|anomalous', text, re.IGNORECASE)
                    if match:
                        decisao_llm = match.group().lower()

                        # Telemetria por host (bloco [4] do resumo). Só regista;
                        # não influencia nenhuma decisão do pipeline.
                        AUDITOR.registar_deteccao_janela(
                            window_id=j_id,
                            label_real=label_real,
                            n_label1=n_label1,
                            previu_anomalo=(decisao_llm == 'anomalous'),
                        )

                        if decisao_llm == 'anomalous':
                            if label_real == 1:
                                print(f"  🎯 [ACERTO - VERDADEIRO POSITIVO] O LLaMA apanhou um ataque real na janela {j_id}.", flush=True)
                                verdadeiros_positivos += 1
                                if n_label1 > 0:
                                    vp_eors += 1
                                else:
                                    vp_eoht += 1
                                anomalias.append(janela)
                            else:
                                print(f"  ❌ [ERRO - FALSO POSITIVO] O LLaMA alucinou. A janela {j_id} era tráfego limpo.", flush=True)
                                falsos_positivos += 1
                                # Podes comentar o 'append' abaixo se NÃO quiseres que o DeepSeek perca tempo a investigar Falsos Positivos
                                anomalias.append(janela)

                        else: # LLM disse Normal
                            if label_real == 0:
                                print(f"  ✅ [ACERTO - VERDADEIRO NEGATIVO] O LLaMA ignorou tráfego benigno corretamente na janela {j_id}.", flush=True)
                                verdadeiros_negativos += 1
                            else:
                                print(f"  ☠️ [PERIGO - FALSO NEGATIVO] O LLaMA não viu o ataque! A janela {j_id} estava comprometida.", flush=True)
                                falsos_negativos += 1
                                if n_label1 > 0:
                                    fn_eors += 1
                                else:
                                    fn_eoht += 1
                    else:
                        print(f"  ❓ [WARN] {j_id} — output fora do padrão: {repr(text)}", flush=True)

                processed += len(outputs)

        # Imprime o sumário de auditoria do ciclo
        total_logs = processed
        if total_logs > 0:
            print(f"\n📊 [AUDITORIA DO CICLO] Exatidão Imediata: {((verdadeiros_positivos + verdadeiros_negativos) / total_logs) * 100:.2f}%", flush=True)
        print(f"   VP: {verdadeiros_positivos} | VN: {verdadeiros_negativos} | FP: {falsos_positivos} | FN: {falsos_negativos}")
        print(f"[MOTOR] {len(janelas)} janelas processadas | {len(anomalias)} alertas de anomalia a enviar para o DeepSeek.", flush=True)

        # Regista no acumulador global da sessão (resumo no Ctrl+C)
        AUDITOR.registar_classificacoes(
            vp=verdadeiros_positivos,
            fp=falsos_positivos,
            vn=verdadeiros_negativos,
            fn=falsos_negativos,
            n_janelas=len(janelas),
            vp_eors=vp_eors,
            fn_eors=fn_eors,
            vp_eoht=vp_eoht,
            fn_eoht=fn_eoht,
        )

        _log_mem_gpu("deteccao-fim")
        return anomalias

    finally:
        if os.path.exists(temp_csv_path):
            os.remove(temp_csv_path)


# ==========================================
# 4. ROOT CAUSE ANALYSIS
# ==========================================

def gravar_debug_rca(registo: dict) -> None:
    """Flight recorder do RCA: grava cada investigação num JSONL diário em
    logs/rca_debug/ — janela vista pelo modelo (prompt), pesquisas MCP,
    resposta bruta, veredicto e verdade. Analisável com analisar_rca_debug.py.
    Nunca interrompe a produção em caso de falha."""
    try:
        pasta = PROJECT_ROOT / "logs" / "rca_debug"
        pasta.mkdir(parents=True, exist_ok=True)
        caminho = pasta / f"rca_{time.strftime('%Y%m%d')}.jsonl"
        with open(caminho, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(registo, ensure_ascii=False, default=str) + "\n")
    except Exception as e:
        print(f"[RCA][DEBUG][WARN] Falha ao gravar flight recorder: {e}", flush=True)

# O motor de investigação (compressão de janelas, protocolo de índices,
# loop agentico MCP, orçamento de contexto e resolução #n → es_id) vive em
# app/services/soc_investigator.py e é partilhado com test_gemma4_soc.py.

def acionar_investigacao_avancada(window_id: str, sequencia_logs_raw: list, loop=None, label_real=None, n_label1=None, n_label2=None) -> str:
    print(f"\n[RCA] Investigando a janela temporal {window_id}...", flush=True)
    t_inv = time.time()
    investigacao_ok = True

    try:
        rag_path = PROJECT_ROOT / "app" / "controllers" / "rag_controller.py"
        spec = importlib.util.spec_from_file_location("rag_controller_module", rag_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Não foi possível carregar rag_controller.py a partir de {rag_path}")
        rag_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rag_mod)
        ask_llm_fn = rag_mod.ask_llm
    except Exception as e:
        print(f"[RCA][ERROR] Falha ao importar ask_llm: {e}", flush=True)
        return f"❌ ask_llm indisponível: {e}"

    # Compressão determinística + protocolo de índices (rastreabilidade em
    # index_map — o LLM nunca transcreve es_ids; ver soc_investigator D1/D2).
    # Nota de projeto: a deteção é feita inteiramente por prompt engineering —
    # não há regras determinísticas, pistas por janela nem pisos de veredicto
    # impostos por código (guard D6 removido a 2026-07-09).
    prompt, index_map = construir_prompt_investigacao(
        window_id,
        sequencia_logs_raw,
        policy_context=build_policy_context_for_investigation(),
    )

    # es_ids reais de TODOS os logs desta janela (o index_map guarda-os por grupo).
    # Persistimo-los na anomalia para o "Mostrar log bruto" reconstruir os documentos
    # reais no Elasticsearch mesmo quando o RCA não fixa um es_id único (anomalia win_*).
    import json as _json
    _window_ids: list = []
    for _g in (index_map or {}).values():
        for _eid in (_g.get("es_ids") or []):
            if _eid and _eid != "N/A" and _eid not in _window_ids:
                _window_ids.append(_eid)
    window_es_ids_json = _json.dumps(_window_ids) if _window_ids else None

    es_log_id_final = window_id
    severidade_final = "high"
    relatorio_raw = ""
    # Sinais explícitos do veredicto do RCA para a auditoria (ver audit_stats):
    # root_cause_index não-null = "há ataque"; is_policy_violation = policy ativa;
    # attack_detected = veredicto binário declarado no próprio relatório.
    tem_causa_raiz = None
    violacao_policy = None
    attack_detected = None
    trace_mcp: list = []  # flight recorder das rondas/tools da investigação

    try:
        try:
            # Reutiliza o loop de eventos existente se disponível para evitar
            # ConnectErrors de sockets reabertos
            if loop and loop.is_running():
                coro = executar_investigacao_mcp(
                    prompt, model=LLM_MODEL, trace=trace_mcp,
                )
                relatorio_raw = asyncio.run_coroutine_threadsafe(coro, loop).result()
            else:
                relatorio_raw = asyncio.run(
                    executar_investigacao_mcp(
                        prompt, model=LLM_MODEL, trace=trace_mcp,
                    )
                )
        except Exception as mcp_err:
            print(f"[RCA][WARN] Falha na chamada MCP, a tentar fallback local: {mcp_err}", flush=True)
            relatorio_raw = ""

        if not relatorio_raw or str(relatorio_raw).startswith("❌"):
            relatorio_raw = ask_llm_fn(
                prompt=prompt,
                model=LLM_MODEL,
                metrics_service="anomaly_service",
                metrics_operation="root_cause_analysis"
            )

        # Pós-processamento: extração/reparação do JSON, resolução #n → es_id
        # no relatório e validação da causa raiz contra o index_map.
        resultado = pos_processar_resposta(str(relatorio_raw or ""), index_map)
        data = resultado["data"] or {}
        tem_causa_raiz = bool(resultado["root_cause_es_id"])
        attack_detected = resultado.get("attack_detected")

        titulo = resultado["title"] or f"Anomalia: {window_id}"
        descricao_curta = resultado["short_description"] or "Anomalia comportamental detetada. Ver relatório para detalhes."
        corpo = resultado["report"] or str(relatorio_raw)
        # Visibilidade da decisão nos logs do daemon (auditoria de LOWs/FNs)
        print(f"[RCA][AI] Veredicto: {titulo} — {descricao_curta}", flush=True)

        if resultado["severity"]:
            severidade_final = resultado["severity"]
            print(f"[RCA][AI] Severidade avaliada: {severidade_final.upper()}", flush=True)

        policy_alignment = data.get("policy_alignment") or {}
        if isinstance(policy_alignment, dict):
            is_policy_violation = policy_alignment.get("is_policy_violation")
            violacao_policy = (is_policy_violation is True)
            # Se quebra a política corporativa, a severidade NÃO deve cair para LOW automaticamente.
            if is_policy_violation is True:
                if severidade_final in ["low", "medium"]:
                    severidade_final = "high"  # Sobe a importância se houver quebra de política explícita
                    print("[RCA][AI] Alerta: Quebra de política ativa detetada! Severidade elevada para HIGH.", flush=True)

        if resultado["root_cause_es_id"]:
            es_log_id_final = resultado["root_cause_es_id"]
            print(f"[RCA][AI] Causa raiz resolvida deterministicamente: {es_log_id_final}", flush=True)
        else:
            print(f"[RCA][WARN] Sem índice de causa raiz válido na resposta. Assumindo escopo global da janela.", flush=True)

    except Exception as e:
        investigacao_ok = False
        print(f"[RCA][ERROR] Falha ao processar LLM: {e}", flush=True)
        titulo = f"Alerta de Segurança (Fallback): Janela {window_id}"
        descricao_curta = "Ocorreu uma falha na geração do resumo pela IA. Por favor, reveja o log manualmente."
        corpo = f"**Aviso:** O LLM não gerou um JSON válido. \n\nResposta bruta do LLM:\n```\n{relatorio_raw}\n```"

    # Falso positivo do 1.º estágio: o LogLLM sinalizou a janela como anómala,
    # mas o RCA concluiu explicitamente que é benigna (attack_detected=false).
    # Marca-se a anomalia para o analista poder filtrá-la e para se auditar a
    # taxa de filtragem do pipeline (ver "Filtragem de FPs" no resumo do auditor).
    e_falso_positivo = (attack_detected is False)

    # PERSISTÊNCIA NA BASE DE DADOS
    ext_user, ext_event_code = extract_log_metadata(sequencia_logs_raw)

    with app.app.app_context():
        try:
            anomaly_db = Anomaly.query.filter_by(log_id=str(es_log_id_final)).first()
            if not anomaly_db:
                anomaly_db = create_anomaly_core(
                    log_id=str(es_log_id_final),
                    source="LogLLM_Daemon",
                    description=descricao_curta,
                    severity=severidade_final,
                    false_positive=e_falso_positivo,
                    window_es_ids=window_es_ids_json,
                    user=ext_user,
                    event_code=ext_event_code
                )
                _tag_fp = " [FALSO POSITIVO]" if e_falso_positivo else ""
                print(f"[BD][INFO] Anomalia criada ({severidade_final.upper()}){_tag_fp} - ID: {anomaly_db.id} | Resumo: {descricao_curta}", flush=True)
            else:
                if not anomaly_db.user and ext_user:
                    anomaly_db.user = ext_user
                if not anomaly_db.event_code and ext_event_code:
                    anomaly_db.event_code = ext_event_code
                if e_falso_positivo and not anomaly_db.false_positive:
                    anomaly_db.mark_false_positive(source="rca")

            policy_context = build_policy_context_for_investigation()
            inv_id = auto_create_investigation(
                anomaly_db.id,
                corpo,
                suggested_title=titulo,
                policy_context=policy_context,
            )
            db.session.commit()
            print(f"[BD][OK] Transação atómica guardada para {es_log_id_final}", flush=True)

        except Exception as e:
            db.session.rollback()
            print(f"[BD][ERROR] Falha de integridade na BD: {e}", flush=True)

    dur_inv = time.time() - t_inv
    AUDITOR.registar_investigacao(
        dur_inv, severidade=severidade_final, sucesso=investigacao_ok, window_id=window_id
    )

    veredicto = None
    if label_real is not None:
        # Auditoria do 2.º estágio: attack_detected é o sinal primário;
        # fallback: severidade ≥ MEDIUM, causa-raiz ou violação de policy.
        veredicto = AUDITOR.registar_veredicto_rca(
            int(label_real),
            severidade_final,
            tem_causa_raiz=tem_causa_raiz,
            violacao_policy=violacao_policy,
            attack_detected=attack_detected,
            n_label1=n_label1,
            n_label2=n_label2,
            window_id=window_id,
        )

    # Flight recorder: tudo o que é preciso para julgar o relatório contra
    # a evidência que o modelo realmente viu (ver analisar_rca_debug.py).
    gravar_debug_rca({
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "window_id": window_id,
        "model": LLM_MODEL,
        "label_real": label_real,
        "n_label1": n_label1,
        "n_label2": n_label2,
        "veredicto_auditor": (veredicto or {}).get("categoria"),
        "rca_confirma": (veredicto or {}).get("confirma"),
        "attack_detected": attack_detected,
        "severidade": severidade_final,
        "tem_causa_raiz": tem_causa_raiz,
        "violacao_policy": violacao_policy,
        "root_cause_es_id": es_log_id_final,
        "titulo": titulo,
        "short_description": descricao_curta,
        "duracao_s": round(dur_inv, 1),
        "n_logs_janela": len(sequencia_logs_raw or []),
        "investigacao_ok": investigacao_ok,
        "prompt": prompt,
        "trace_mcp": trace_mcp,
        "resposta_bruta": str(relatorio_raw or "")[:30000],
        "relatorio_final": str(corpo or "")[:30000],
    })

    print(f"[RCA] Investigação de {window_id} concluída em {dur_inv:.1f}s", flush=True)

    return titulo


# ==========================================
# 4b. FILA DE INVESTIGAÇÃO RCA (produtor/consumidor)
# ==========================================
# O ciclo de deteção (LogLLM, GPU) NÃO espera pelo RCA (Ollama): as anomalias
# entram numa fila thread-safe e um worker dedicado consome-as por ordem de
# chegada. Assim, se uma investigação demorar mais do que INTERVALO_MINUTOS,
# o scan seguinte arranca na mesma e o backlog acumula na fila em vez de
# bloquear o daemon.
#
# UM único worker é deliberado:
#   1. preserva a ordem cronológica das investigações (relatórios, estado na
#      BD e auditoria seguem a ordem real das janelas);
#   2. evita investigações concorrentes no mesmo Ollama (o 26B satura a GPU;
#      duas gerações em paralelo são mais lentas do que duas em série).

FILA_RCA: Queue = Queue()


def _rca_worker(mcp_loop) -> None:
    """Consumidor da fila RCA. Corre numa thread própria até receber None."""
    while True:
        item = FILA_RCA.get()
        if item is None:  # sentinela de shutdown
            FILA_RCA.task_done()
            break
        try:
            # Identidade de conteúdo da janela (conjunto dos _id do ES). Serve para
            # não repetir investigações já feitas na MESMA configuração de análise.
            # Desligado por omissão: ver app/services/janela_registo.py.
            from app.services import janela_registo as _jr
            _cid = _jr.id_conteudo(
                item.get("host") or (item["logs"][0].get("Computer") if item.get("logs") else None),
                [l.get("es_id") for l in (item.get("logs") or []) if isinstance(l, dict)],
            )
            _anterior = _jr.ja_investigada(_cid) if _jr.skip_ativo() else None
            if _anterior:
                print(
                    f"[RCA][SKIP] {item['window_id']}: conteúdo idêntico a "
                    f"{_anterior['window_id']} (investigada em {_anterior['ts']}, "
                    f"veredicto {_anterior.get('veredicto')}). "
                    f"Desligar com RCA_SKIP_JANELAS_REPETIDAS=0.",
                    flush=True,
                )
                continue  # o task_done() do finally é o único — não duplicar aqui

            acionar_investigacao_avancada(
                item["window_id"], item["logs"],
                loop=mcp_loop,
                label_real=item.get("label_real"),
                n_label1=item.get("n_label1"),
                n_label2=item.get("n_label2"),
            )
            _jr.registar(_cid, item["window_id"])
        except Exception as e:
            print(
                f"[RCA][FILA][ERROR] Investigação de {item.get('window_id')} "
                f"falhou: {e}",
                flush=True,
            )
        finally:
            FILA_RCA.task_done()
        pendentes = FILA_RCA.qsize()
        if pendentes:
            print(f"[RCA][FILA] {pendentes} janela(s) em espera.", flush=True)


# ==========================================
# 5. DAEMON LOOP (Streaming Simulation)
# ==========================================

def iniciar_servico():
    print("=" * 70, flush=True)
    print("LogLLM Anomaly Service (LMD) - MODO REAL-TIME STREAMING", flush=True)
    print("=" * 70, flush=True)

    # Paragem graciosa a partir da interface web (daemon_manager envia
    # CTRL_BREAK_EVENT): converte SIGBREAK em KeyboardInterrupt para que o
    # caminho de shutdown (drenagem da fila + resumo do auditor) seja o mesmo
    # do Ctrl+C na consola. Sem isto, SIGBREAK mataria o processo sem resumo.
    try:
        import signal as _signal

        def _sigbreak_para_interrupt(_sig, _frame):
            raise KeyboardInterrupt

        _signal.signal(_signal.SIGBREAK, _sigbreak_para_interrupt)
    except (ImportError, AttributeError, ValueError):
        pass  # plataforma sem SIGBREAK ou fora do main thread

    if not get_recent_lmd_windows:
        print("[FATAL] Função 'get_recent_lmd_windows' não encontrada no elastic.py. Abortando.")
        return

    try:
        torch.cuda.empty_cache()
        model = LogLLM(
            Bert_path, Llama_path,
            ft_path=ft_path,
            is_train_mode=False,
            device=device,
            max_content_len=max_content_len,
            max_seq_len=max_seq_len
        )
        collator = CustomCollator(
            model.Bert_tokenizer, max_seq_len=max_seq_len, max_content_len=max_content_len
        )
        print("[OK] Modelo LogLLM e Collator carregados com sucesso.\n", flush=True)
        _log_mem_gpu("apos-carregar-modelo", reset_peak=True)

    except Exception as e:
        print(f"[FATAL] Falha no carregamento do modelo: {e}", flush=True)
        return

    # --- Inicializa a thread de background para o MCP ---
    mcp_loop = asyncio.new_event_loop()
    from threading import Thread
    t = Thread(target=mcp_loop.run_forever, daemon=True)
    t.start()
    # ----------------------------------------------------

    # --- Worker da fila RCA: deteção e investigação desacopladas ---
    rca_thread = Thread(target=_rca_worker, args=(mcp_loop,), daemon=True, name="rca-worker")
    rca_thread.start()
    # ----------------------------------------------------------------

    ciclo = 0
    try:
        while True:
            ciclo += 1
            t0 = time.time()

            print(f"\n>>> CICLO #{ciclo} [{time.strftime('%Y-%m-%d %H:%M:%S')}]", flush=True)

            janelas = []
            try:
                # O Cursor do Elastic API (Scroll) mantém a nossa posição temporal
                janelas = get_recent_lmd_windows(index_name=INDEX_NAME, minutos=INTERVALO_MINUTOS, max_seq=max_seq_len)

                if not janelas:
                    print("[1/3] Sem tráfego novo no Elasticsearch. Em modo escuta...", flush=True)
                else:
                    print(f"[1/3] {len(janelas)} novas janelas temporais extraídas da stream.", flush=True)

                    anomalias = inferir_anomalias(model, collator, janelas)

                    if anomalias:
                        # Produtor: enfileira e segue para o próximo scan sem
                        # esperar pelo RCA (o worker consome por ordem FIFO).
                        for a in anomalias:
                            FILA_RCA.put(a)
                        print(
                            f"[3/3] {len(anomalias)} anomalias → fila RCA "
                            f"(em espera: {FILA_RCA.qsize()}). Deteção continua sem bloquear.",
                            flush=True,
                        )
                    else:
                        print("[3/3] Ciclo limpo. Rede estabilizada.", flush=True)

            except Exception as e:
                import traceback
                print(f"[ERROR NO CICLO] {e}", flush=True)
                traceback.print_exc()
            finally:
                torch.cuda.empty_cache()
                dur_ciclo = time.time() - t0
                AUDITOR.registar_ciclo(dur_ciclo, com_trafego=bool(janelas))
                print(f"✓ Ciclo #{ciclo} avaliado em {dur_ciclo:.2f}s", flush=True)

            print(f"[ESPERA] Próximo Scan em {INTERVALO_MINUTOS} minutos...", flush=True)
            # Para testares rápido, podes reduzir este sleep de 5 minutos para 5 segundos temporariamente
            # Paragem via interface web: quando lançado pelo daemon_manager, a
            # espera é fatiada e verifica um ficheiro-sentinela (os sinais de
            # consola não são entregues a processos sem consola no Windows).
            stop_file = os.environ.get("FOCUSPA_DAEMON_STOPFILE")
            if stop_file:
                restante = INTERVALO_MINUTOS * 60
                while restante > 0:
                    time.sleep(min(5, restante))
                    restante -= 5
                    if os.path.exists(stop_file):
                        print("[INTERRUPÇÃO] Pedido de paragem recebido da interface web.", flush=True)
                        raise KeyboardInterrupt
            else:
                time.sleep(INTERVALO_MINUTOS * 60)

    except KeyboardInterrupt:
        print("\n[INTERRUPÇÃO] Analista desligou o Daemon. A limpar VRAM.", flush=True)
        # Drena a fila RCA antes de sair? Por omissão NÃO: descarta o backlog
        # e regista quanto ficou por investigar (RCA_DRAIN_ON_EXIT=1 para drenar).
        pendentes = FILA_RCA.qsize()
        if pendentes and os.environ.get("RCA_DRAIN_ON_EXIT", "0") == "1":
            print(f"[RCA][FILA] A drenar {pendentes} investigação(ões) pendente(s) antes de sair (Ctrl+C de novo para forçar)...", flush=True)
            try:
                FILA_RCA.join()
                pendentes = 0
            except KeyboardInterrupt:
                pendentes = FILA_RCA.qsize()
                print("[RCA][FILA] Drenagem interrompida.", flush=True)
        if pendentes:
            print(f"[RCA][FILA] ⚠️ {pendentes} investigação(ões) descartada(s) no shutdown.", flush=True)
            with FILA_RCA.mutex:  # esvazia já — a sentinela fica à cabeça
                FILA_RCA.queue.clear()
        FILA_RCA.put(None)  # sentinela: termina o worker graciosamente
        # Desligar o loop graciosamente
        mcp_loop.call_soon_threadsafe(mcp_loop.stop)
        torch.cuda.empty_cache()
        # Sumário final de métricas da sessão (Auditor)
        print("\n" + AUDITOR.resumo(), flush=True)

if __name__ == '__main__':
    iniciar_servico()
