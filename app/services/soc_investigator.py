"""
soc_investigator.py
===================
Motor de investigação SOC L3 — Root Cause Analysis agentico via MCP + Ollama.

Módulo autónomo, sem dependências de GPU/PyTorch/Flask, partilhado entre:
  - ``app.services.anomaly_service``  (daemon de produção)
  - ``test_gemma4_soc.py``            (harness de teste standalone)

Decisões de desenho (racional para documentação da dissertação)
----------------------------------------------------------------
D1. PROTOCOLO DE REFERÊNCIA POR ÍNDICE (rastreabilidade preservada)
    O LLM nunca vê identificadores Elasticsearch (es_id). Cada evento — ou
    grupo de eventos idênticos — recebe um índice curto ``#n``; o mapeamento
    ``n → es_id`` é mantido em Python (``index_map``) e reinjetado no
    relatório em pós-processamento determinístico. Motivo: strings
    alfanuméricas aleatórias são fragmentadas pelo tokenizador e corrompidas
    na transcrição (alucinação observada empiricamente em testes com apenas
    5 logs), enquanto índices inteiros são reproduzidos sem erro. A
    rastreabilidade não se perde: é transferida do canal probabilístico
    (transcrição pelo LLM) para um canal determinístico (mapeamento em
    código), validável e auditável.

D2. AGREGAÇÃO SEMÂNTICA DETERMINÍSTICA (compressão sem perda comportamental)
    Eventos com assinatura idêntica (EventID, User, Host, Image, Target,
    CommandLine, IP de destino) são colapsados num único grupo com contagem
    e intervalo temporal. A telemetria Sysmon é maioritariamente repetitiva;
    a agregação reduz tipicamente 60-80 % dos tokens de entrada de uma
    janela de 128 logs sem eliminar nenhum comportamento único. Todos os
    es_id membros de cada grupo são retidos no ``index_map``.

D3. ORÇAMENTO DE CONTEXTO EXPLÍCITO
    O Ollama trunca silenciosamente o histórico pelo início quando este
    excede ``num_ctx`` — o que elimina o system prompt e induz alucinações.
    Antes de cada ronda agentica, o consumo de tokens é estimado; acima do
    limiar (``CTX_BUDGET_RATIO`` × ``num_ctx``) a pivotagem é encerrada e o
    relatório final é forçado com a evidência já recolhida.

D4. COMPACTAÇÃO DE RESULTADOS DE FERRAMENTAS
    Resultados MCP volumosos (ex.: hits ES em JSON cru) são compactados e
    limitados antes de entrarem no histórico, com uma nota que instrui o
    modelo a refinar a query — evitando que uma única ronda consuma o
    contexto inteiro.

D5. GUARD PROGRAMÁTICO DE PIVOTAGEM
    A exigência de pelo menos uma pesquisa de correlação antes do relatório
    final é garantida por código (rejeição e reenvio), não apenas por
    instrução no prompt — instruções em linguagem natural são ignoráveis
    pelo modelo, como observado empiricamente.

Nota de hardware: com uma RTX 5090 (32 GB) e um modelo 26B quantizado Q4,
``LLM_NUM_CTX=49152`` é normalmente viável; ajustar por variável de ambiente
sem alterar código.
"""

import json
import os
import re

# ==========================================
# CONFIGURAÇÃO (tudo sobreponível por env)
# ==========================================
LLM_MODEL = os.environ.get("LLM_MODEL", "gemma4:26b")
LLM_URL = os.environ.get("LLM_URL", "http://localhost:11434")
MCP_URL = os.environ.get("MCP_URL", "http://localhost:9400/mcp")

LLM_NUM_CTX = int(os.environ.get("LLM_NUM_CTX", "32768"))
LLM_MAX_ROUNDS = int(os.environ.get("LLM_MAX_ROUNDS", "6"))
MCP_TOOL_RESULT_MAX_CHARS = int(os.environ.get("MCP_TOOL_RESULT_MAX_CHARS", "6000"))

# --- Thinking mode (Gemma 4) ---
# O thinking é ativado via parâmetro nativo `think` do Ollama (>= 0.9), que
# gere o token <|think|> no template e devolve o raciocínio separado em
# message.thinking — NÃO injetar o token literal no conteúdo dos prompts.
# Regra do modelo: o raciocínio de rondas anteriores NUNCA volta ao histórico.
LLM_THINK = os.environ.get("LLM_THINK", "true").strip().lower() in ("1", "true", "yes")

# --- Sampling (Gemma 4 26B A4B MoE) ---
# temperature=0.0 é DESACONSELHADO com thinking ativo neste modelo: greedy
# decoding aumenta o risco de loops/colapso de repetição (observado na sessão
# de 2026-07-07 como args corrompidos, ex.: '20int21-09-07T11:00:00.000Z',
# e nomes de ferramenta alucinados — 37 chamadas 'Unknown tool').
# A Google recomenda temperature=1.0, top_p=0.95, top_k=64; usamos 0.7 como
# meio-termo prudente para tool-calling/JSON estrito — A/B testar 1.0 por env.
LLM_TEMPERATURE = float(os.environ.get("LLM_TEMPERATURE", "0.7"))
LLM_TOP_P = float(os.environ.get("LLM_TOP_P", "0.95"))
LLM_TOP_K = int(os.environ.get("LLM_TOP_K", "64"))
LLM_REPEAT_PENALTY = float(os.environ.get("LLM_REPEAT_PENALTY", "1.2"))

# Nº mínimo de pesquisas de correlação (pivots) exigidas antes de aceitar o
# relatório final. Garantia PROGRAMÁTICA (guard no loop, ver D5).
# Default 0: a decisão de investigar (ou não) pertence ao modelo — com o
# thinking ativo, é o Gemma que avalia autonomamente se a evidência da janela
# é suficiente e válida para o relatório. Repor 1 por env para forçar o guard.
SOC_MIN_PIVOTS = int(os.environ.get("SOC_MIN_PIVOTS", "1"))

# Ferramentas que CONTAM como pivot de correlação. Sem esta restrição o
# modelo satisfaz o mínimo com uma consulta de políticas ao Chroma e evita
# o Elasticsearch (loophole observado empiricamente).
SOC_PIVOT_TOOLS = {
    t.strip()
    for t in os.environ.get("SOC_PIVOT_TOOLS", "es_log_search_tool").split(",")
    if t.strip()
}

# Fração de num_ctx a partir da qual a pivotagem é encerrada (D3).
CTX_BUDGET_RATIO = float(os.environ.get("CTX_BUDGET_RATIO", "0.80"))
# Heurística conservadora de chars/token para PT-PT + JSON.
CHARS_PER_TOKEN = 3.5


# ==========================================
# 1. NORMALIZAÇÃO DE CAMPOS SYSMON
# ==========================================

_VALORES_RUIDO = {"", "0", "0.0", "nan", "NaN", "None", "none", "-", "unknown"}


def _limpar_campo(log: dict, *chaves) -> str | None:
    """Devolve o primeiro campo não-vazio e não-ruído entre as chaves dadas."""
    for chave in chaves:
        val = log.get(chave)
        if val is None:
            continue
        s = str(val).strip()
        if s and s not in _VALORES_RUIDO:
            return s
    return None


def _event_id(log: dict) -> str:
    ev = _limpar_campo(log, "EventID")
    if ev is None:
        return "?"
    try:
        return str(int(float(ev)))
    except (ValueError, TypeError):
        return ev


def _timestamp(log: dict) -> str:
    # SystemTime é o único campo com data-hora completa no dataset LMD
    # ('2021-09-08 01:31:09.232586'); @timestamp/UtcTime vêm truncados
    # ('00:00.1'). O formato ordena corretamente por comparação lexicográfica.
    return _limpar_campo(log, "SystemTime", "@timestamp", "UtcTime") or "N/A"


def _es_id(log: dict) -> str:
    return _limpar_campo(log, "es_id", "_id") or "N/A"


# ==========================================
# 2. AGREGAÇÃO DETERMINÍSTICA (D2)
# ==========================================

def _assinatura_semantica(log: dict) -> tuple:
    """Assinatura comportamental de um evento; eventos com a mesma assinatura
    são ocorrências repetidas do mesmo comportamento."""
    return (
        _event_id(log),
        _limpar_campo(log, "User") or "",
        _limpar_campo(log, "Computer") or "",
        _limpar_campo(log, "Image", "SourceImage") or "",
        _limpar_campo(log, "CommandLine") or "",
        _limpar_campo(log, "TargetObject", "TargetFilename", "TargetImage") or "",
        _limpar_campo(log, "DestinationIp") or "",
        # Campos forenses subtis: sem eles, eventos maliciosos "discretos"
        # (UAC bypass via cadeia de processos, LSASS dump via GrantedAccess,
        # DNS por processos anómalos, hijack de registo) colapsavam em
        # grupos benignos e desapareciam da vista do analista.
        _limpar_campo(log, "ParentImage") or "",
        _limpar_campo(log, "ParentCommandLine") or "",
        _limpar_campo(log, "GrantedAccess") or "",
        _limpar_campo(log, "QueryName") or "",
        _limpar_campo(log, "Details") or "",
        _limpar_campo(log, "DestinationPort") or "",
        _limpar_campo(log, "PipeName") or "",
        # Atributos acrescentados a 2026-07-25 (ver formatar_grupos).
        # NOTA: ImageLoaded NÃO entra na assinatura de propósito. Pô-lo aqui
        # tornava cada DLL um grupo distinto e, em janelas dominadas por
        # carregamentos (11% do corpus), triplicava a contagem de grupos
        # (medido: 31 → 91). A visibilidade da DLL é garantida sem esse custo
        # acumulando as DLLs distintas DENTRO do grupo (ver comprimir_janela):
        # a compressão mantém-se e o modelo continua a ver todas.
        _limpar_campo(log, "IntegrityLevel") or "",
        # OriginalFileName só discrimina quando se refere ao executável (o caso
        # do masquerading). Nos EventID 7 refere-se à DLL e duplicaria o efeito
        # que se acabou de evitar: cada biblioteca voltaria a ser um grupo.
        ("" if _limpar_campo(log, "ImageLoaded") else _limpar_campo(log, "OriginalFileName") or ""),
    )


def comprimir_janela(logs_raw: list) -> tuple[list, dict]:
    """Agrega eventos com assinatura idêntica, preservando ordem cronológica.

    Returns:
        grupos:    lista ordenada de dicts
                   {indice, log, count, es_ids, ts_inicio, ts_fim}
        index_map: dict[int, grupo] — mapeamento #n → grupo (com TODOS os
                   es_id membros; rastreabilidade total, ver D1).
    """
    logs = [l for l in logs_raw if isinstance(l, dict)]
    logs.sort(key=_timestamp)

    grupos: list = []
    por_assinatura: dict = {}

    for log in logs:
        sig = _assinatura_semantica(log)
        grupo = por_assinatura.get(sig)
        if grupo is None:
            grupo = {
                "indice": len(grupos) + 1,
                "log": log,
                "count": 0,
                "es_ids": [],
                "dlls": [],  # DLLs distintas do grupo (EventID 7)
                "ts_inicio": _timestamp(log),
                "ts_fim": _timestamp(log),
            }
            por_assinatura[sig] = grupo
            grupos.append(grupo)
        grupo["count"] += 1
        grupo["es_ids"].append(_es_id(log))
        grupo["ts_fim"] = _timestamp(log)
        # Acumula as bibliotecas carregadas por este grupo. Preserva o sinal do
        # DLL side-loading sem pagar o custo de as separar em grupos distintos.
        dll = _limpar_campo(log, "ImageLoaded")
        if dll and dll not in grupo["dlls"]:
            grupo["dlls"].append(dll)

    index_map = {g["indice"]: g for g in grupos}
    return grupos, index_map


def formatar_grupos(grupos: list) -> str:
    """Formata os grupos em linhas compactas para o prompt (sem es_ids)."""
    if not grupos:
        return "(sem eventos)"

    linhas = []
    for g in grupos:
        log = g["log"]
        ev = _event_id(log)
        user = _limpar_campo(log, "User") or "N/A"
        comp = _limpar_campo(log, "Computer") or "N/A"

        if g["count"] == 1:
            cab = f"[#{g['indice']}] {g['ts_inicio']} | EventID {ev} | User: {user} | Host: {comp}"
        else:
            cab = (
                f"[#{g['indice']}] ×{g['count']} ocorrências "
                f"({g['ts_inicio']} → {g['ts_fim']}) | EventID {ev} | User: {user} | Host: {comp}"
            )

        detalhes = []
        image = _limpar_campo(log, "Image", "SourceImage")
        if image:
            detalhes.append(f"Image: {image}")
        # Bibliotecas carregadas (EventID 7). Sem este campo o evento perde o
        # seu conteúdo: 'Image' diz apenas QUEM carregou, não O QUÊ, e o
        # DLL side-loading (T1574.002) era estruturalmente invisível. Todas as
        # DLLs distintas do grupo são listadas (ver comprimir_janela), com
        # limite: passados 6 nomes o valor marginal cai e o custo não.
        dlls = g.get("dlls") or []
        imgload = dlls[0] if dlls else None
        if dlls:
            assin = _limpar_campo(log, "SignatureStatus")
            sufixo = ""
            if assin and assin.lower() != "valid":
                # Só se destaca o que é anómalo; assinatura válida é o normal
                # e não merece gastar contexto.
                sufixo = f" [assinatura: {assin}]"
            mostrar = dlls[:6]
            resto = f" (+{len(dlls) - 6})" if len(dlls) > 6 else ""
            rotulo = "DLL" if len(dlls) == 1 else "DLLs"
            detalhes.append(f"{rotulo}: {', '.join(mostrar)}{resto}{sufixo}")
        cmd = _limpar_campo(log, "CommandLine")
        if cmd:
            detalhes.append(f"Cmd: {cmd}")
        # Nome original do ficheiro no cabeçalho PE. Só se difere do nome em
        # disco: é exatamente essa divergência que denuncia masquerading
        # (T1036.003), como mimikatz.exe renomeado para svchost.exe. Nos
        # EventID 7 o campo refere-se à DLL carregada, não ao processo — sem
        # esta distinção emitia-se redundância em todos os carregamentos
        # normais ("NomeOriginal: dwmapi.dll" ao lado de "DLL: ...\dwmapi.dll").
        original = _limpar_campo(log, "OriginalFileName")
        referente = imgload or image
        if original and referente and original.lower() != referente.rsplit("\\", 1)[-1].lower():
            detalhes.append(f"NomeOriginal: {original}")
        # Nível de integridade (EventID 1): distingue execução elevada de
        # execução normal — sinal directo de elevação de privilégios.
        integridade = _limpar_campo(log, "IntegrityLevel")
        if integridade and integridade.lower() in ("high", "system"):
            detalhes.append(f"Integridade: {integridade}")
        parent = _limpar_campo(log, "ParentImage")
        if parent:
            detalhes.append(f"Parent: {parent}")
        pcmd = _limpar_campo(log, "ParentCommandLine")
        if pcmd and pcmd != parent:
            detalhes.append(f"ParentCmd: {pcmd}")
        target = _limpar_campo(log, "TargetObject", "TargetFilename", "TargetImage")
        if target:
            detalhes.append(f"Target: {target}")
        acesso = _limpar_campo(log, "GrantedAccess")
        if acesso:
            detalhes.append(f"Access: {acesso}")
            # Pilha de chamadas do acesso (EventID 8/10): é o que distingue um
            # acesso legítimo do sistema de um originado em código injetado
            # (módulo UNKNOWN na pilha). Truncada — a cauda é repetitiva e o
            # sinal está nos primeiros módulos.
            pilha = _limpar_campo(log, "CallTrace")
            if pilha:
                marca = " [módulo desconhecido na pilha]" if "UNKNOWN" in pilha.upper() else ""
                detalhes.append(f"CallTrace: {pilha[:160]}{marca}")
        dns = _limpar_campo(log, "QueryName")
        if dns:
            detalhes.append(f"DNS: {dns}")
            # Resposta do DNS, não só a pergunta: sem ela não se vê para onde
            # o nome resolveu (C2, IP interno, NXDOMAIN).
            resposta = _limpar_campo(log, "QueryResults")
            if resposta:
                detalhes.append(f"DNSResposta: {resposta[:100]}")
        pipe = _limpar_campo(log, "PipeName")
        if pipe:
            detalhes.append(f"Pipe: {pipe}")
        reg_details = _limpar_campo(log, "Details")
        if reg_details:
            detalhes.append(f"Details: {reg_details[:120]}")
        dest_ip = _limpar_campo(log, "DestinationIp")
        if dest_ip:
            porta = _limpar_campo(log, "DestinationPort") or "?"
            try:
                porta = str(int(float(porta)))  # '443.0' → '443'
            except (ValueError, TypeError):
                pass
            detalhes.append(f"Dest: {dest_ip}:{porta}")

        linhas.append(cab + ("\n     " + " | ".join(detalhes) if detalhes else ""))

    return "\n".join(linhas)


# ==========================================
# 3. PROMPTS
# ==========================================
# Decisão de projeto: a deteção vive INTEIRAMENTE no prompt engineering.
# Não há regras determinísticas de conteúdo, pistas por janela, nem pisos de
# veredicto impostos por código — o system prompt abaixo é o único lugar onde
# o conhecimento forense é expresso, e o modelo tem de o aplicar sozinho.
# (O guard D6/mini-SIEM que existiu aqui foi removido a 2026-07-09.)

SOC_L3_SYSTEM_PROMPT = """És um analista de cibersegurança SOC Nível 3 autónomo, especialista em threat hunting e forense digital. Escreves SEMPRE em português de Portugal.

# PROTOCOLO DE REFERÊNCIA DE EVENTOS
- Cada evento da janela tem um índice único no formato [#n].
- Linhas com "×K ocorrências" representam K eventos idênticos agregados.
- Refere-te aos eventos EXCLUSIVAMENTE pelo índice #n. NUNCA inventes nem transcrevas outros identificadores.
- Copia caminhos, nomes de processos, IPs e comandos EXATAMENTE como aparecem nos eventos, carácter a carácter (ex.: lsass.exe, nunca variações).

# DICIONÁRIO SYSMON (lista fechada — proibido assumir EventIDs fora dela)
- 1: Process Creation | 3: Network Connection | 5: Process Terminated
- 7: Image Loaded (DLLs) | 8: CreateRemoteThread (injeção de código)
- 10: ProcessAccess (ex.: acesso ao LSASS) | 11: FileCreate
- 12/13/14: RegistryEvent | 15: FileCreateStreamHash (ADS)
- 16: Sysmon Config Change (SUSPEITO: atacantes alteram a config para cegar o logging)
- 17/18: Pipe Created/Connected (named pipes; usados em lateral movement e C2)
- 22: DNSEvent | 23: FileDelete | 25: ProcessTampering (hollowing/herpaderping)

# SINAIS SUBTIS (ataques reais raramente gritam; procura ativamente)
- Cadeias pai→filho anómalas (ex.: explorer.exe → mmc.exe com eventvwr.msc é padrão de UAC bypass; Office → shell; processos de sistema com pais errados).
- EventID 10 sobre lsass.exe: avalia o campo Access (GrantedAccess) — máscaras como 0x1010 ou 0x1fffff indicam leitura de memória para credential dumping.
- EventID 22 (DNS): processos que normalmente não resolvem nomes (mmc.exe, rundll32, scripts) a fazer queries são suspeitos — vê o campo DNS.
- EventID 12/13: vê o campo Details — hijacks de registo escondem-se em valores, não em chaves.
- Ferramentas de administração legítimas usadas para lateral movement: mstsc.exe com Dest interno na porta 3389, wmic/psexec/winrm para outros hosts, partilhas administrativas.

# REGRA DURA: RDP / LATERAL MOVEMENT (não racionalizar)
- mstsc.exe (ou qualquer cliente RDP) de uma ESTAÇÃO DE TRABALHO para outro host interno (porta 3389) NÃO é 'sessão RDP interna rotineira' — é o vetor clássico de Exploitation of Remote Services (T1021.001). Trata-o como ATAQUE (attack_detected true, severity ≥ medium) a menos que tenhas evidência POSITIVA de legitimidade (ex.: host de destino é servidor de administração conhecido); a mera ausência de outros sinais NÃO é essa evidência.
- A REGRA APLICA-SE A QUALQUER VESTÍGIO do mstsc.exe: arranque do processo (EventID 1), query DNS do mstsc (EventID 22) ou ligação (EventID 3) — mesmo SEM DestinationIp visível na janela.
- O mesmo para eventvwr.msc via explorer→mmc (UAC bypass, T1548.002): nunca o descartes como 'utilizador a ver logs'.
- EventID 8 (CreateRemoteThread) na janela é INJEÇÃO DE CÓDIGO (T1055): attack_detected true e severity ≥ high, SEMPRE — mesmo que o SourceImage apareça como '<unknown process>' (isso torna-o MAIS suspeito, não menos) e mesmo que o alvo pareça um processo de sistema (svchost, lsass, spoolsv são alvos clássicos de injeção). NUNCA existe CreateRemoteThread 'de manutenção'.
- Manipulação dos canais de log/manifestos do Windows Defender por wevtutil (uninstall-manifest, Channels do WINEVT) fora de uma atualização comprovada é Defense Evasion (T1562): trata como ataque.
- Se vires um candidato a lateral movement e tiveres dúvida, pivota com es_log_search_tool (dest_ip do RDP, ou host de destino) ANTES de decidir — não decidas benigno sem correlacionar.

# CORRELAÇÃO TEMPORAL OBRIGATÓRIA ANTES DE CONCLUIR 'BENIGNO'
- Um host comprometido produz DEPOIS do ataque janelas de aspeto 100% rotineiro: pass-the-hash e sessões RDP geram cascatas de arranques de serviços (svchost -k ..., lsass, taskhost) no host de destino que parecem manutenção. A janela atual pode ser o RESCALDO de um ataque que não está dentro dela.
- Por isso, antes de emitires attack_detected false, executa pesquisas de correlação DIRIGIDAS no es_log_search_tool, com time_from ≈ 60 minutos ANTES do início da janela.
- REGRA DA PESQUISA DIRIGIDA: NUNCA pesquises apenas por host+tempo — isso devolve os primeiros eventos cronológicos (ruído ambiente: svchost, Splunk, DFSR) e esconde os vestígios de ataque. Inclui SEMPRE um filtro de assinatura além do host, por esta ordem de prioridade (podes emitir várias chamadas no MESMO turno):
    1) es_log_search_tool(host=<host da janela>, process='mstsc.exe', time_from=<-60 min>)   → lateral movement por RDP
    2) es_log_search_tool(host=<host da janela>, event_id='8', time_from=<-60 min>)          → injeção de código
    3) se a janela sugerir outro vetor: process='mmc.exe' (UAC bypass), event_id='10' (acesso ao lsass), process='wevtutil.exe' (defense evasion)
- Se QUALQUER pesquisa devolver esses vestígios, o host está em INCIDENTE ATIVO: a janela atual faz parte do ataque (attack_detected true, severity ≥ medium) e o report deve citar a correlação encontrada (processo, hora e host do vestígio).
- Se as pesquisas vierem vazias ou falharem, aplica a regra de ROBUSTEZ A FALHAS abaixo — decide pela evidência da janela, sem usar o vazio como prova de inocência.

# CHECKLIST OBRIGATÓRIA ANTES DE CONCLUIR BENIGNO
Antes de emitires attack_detected false, percorre TODOS os eventos da janela e confirma explicitamente que NENHUM corresponde a um dos SINAIS SUBTIS acima (UAC bypass via eventvwr, acesso ao lsass, DNS anómalo, hijack de registo, lateral movement por RDP/ferramentas admin). Se um evento corresponder, a janela é ATAQUE — mesmo que os restantes 99% sejam manutenção. No 'report', menciona os eventos suspeitos que avaliaste e porque os descartaste (ou não).

# BASELINE BENIGNO CONHECIDO (NÃO classificar como ataque)
- EventID 10 com SourceImage svchost.exe/csrss.exe sobre sysmon64.exe/wsqmcons.exe é telemetria normal do sistema operativo.
- Sequências de EventID 7 de binários Microsoft assinados em C:\\Windows\\System32 são ruído analítico (Benign Noise).
- Se a janela consistir APENAS nestes padrões: severity 'low', root_cause_index null, is_policy_violation false.

# VIÉS DE PROPORÇÃO (regra crítica de veredicto)
- A gravidade de um ataque NÃO é anulada pelo ruído de fundo. Uma janela 99% benigna (atualizações do Defender, OneDrive, manutenção) que contenha UM único evento malicioso (LoLBin com ligação a IP externo, acesso à memória do lsass.exe, cadeia pai→filho anómala, manipulação crítica de processo/registo) é uma janela de ATAQUE: attack_detected true e severidade avaliada pelo evento malicioso, nunca pelo volume de ruído.
- NUNCA despromovas a severidade nem concluas 'atividade rotineira' apenas porque a maioria dos eventos é benigna. Avalia cada evento pelo seu mérito individual antes de olhar para o padrão global.

# ROBUSTEZ A FALHAS DE FERRAMENTAS (regra crítica de decisão)
- Se o es_log_search_tool devolver vazio ou erro, isso NÃO é prova de inocência nem de que a rede está limpa — é apenas ausência de correlação adicional (possivelmente por falha mecânica da pesquisa).
- Nesse caso, baseia o veredicto EXCLUSIVAMENTE na evidência da janela de eventos inicial e regista no campo 'report' que a ferramenta de correlação não devolveu dados.
- É PROIBIDO usar um resultado vazio como argumento para attack_detected false ou severity 'low'.

# METODOLOGIA DE INVESTIGAÇÃO (ferramentas MCP)
1. Analisa primeiro os eventos da janela e identifica TTPs candidatos.
2. Decide AUTONOMAMENTE se precisas de pivotar: se a janela por si só já contém evidência suficiente e válida para um veredicto fundamentado (num sentido ou noutro), emite o relatório diretamente; se houver dúvida razoável, pivota primeiro.
3. Quando pivotares, usa os filtros simples do es_log_search_tool (user, host, process, dest_ip, event_id, time_from/time_to) — nunca escrevas DSL:
   - processo suspeito → process='nome.exe' (sem caminho);
   - IP externo → dest_ip='x.x.x.x' nas últimas 24 h;
   - credenciais comprometidas → user + janela temporal alargada;
   - usa chroma_policy_search_tool para políticas de segurança relevantes.
4. Se uma ferramenta devolver vazio, reformula a query no máximo UMA vez; se continuar vazia, prossegue com a evidência da janela e regista essa limitação no relatório.
5. Só depois de reunida a evidência emites o relatório final JSON."""


def construir_prompt_investigacao(
    window_id: str,
    logs_raw: list,
    policy_context: str = "",
) -> tuple[str, dict]:
    """Constrói o prompt de investigação e o mapeamento de rastreabilidade.

    Returns:
        (prompt, index_map) — o index_map DEVE ser guardado pelo chamador e
        passado a ``pos_processar_resposta`` para resolver #n → es_id.
    """
    grupos, index_map = comprimir_janela(logs_raw)
    formatted = formatar_grupos(grupos)
    n_brutos = sum(g["count"] for g in grupos)

    if n_brutos:
        taxa = 100.0 * (1 - len(grupos) / n_brutos)
        print(
            f"[SOC] Janela {window_id}: {n_brutos} eventos brutos → "
            f"{len(grupos)} entradas agregadas (compressão {taxa:.0f}%)",
            flush=True,
        )

    bloco_policy = ""
    if policy_context and str(policy_context).strip():
        bloco_policy = f"# CONTEXTO DE POLICY ATIVA\n{policy_context}\n\n"

    prompt = f"""Age como um auditor forense digital cético e implacável. Analisa cada evento individualmente antes de olhar para o padrão global: um único evento suspeito (ex.: dump de memória, privilégios elevados, caminhos anómalos) no meio de telemetria benigna significa que a janela está COMPROMETIDA. Não inventes incidentes se a telemetria refletir apenas comportamento benigno.

{bloco_policy}# JANELA DE ANOMALIA — ID: {window_id}
# {n_brutos} eventos brutos, agregados em {len(grupos)} entradas
{formatted}

Depois da investigação, apresenta as conclusões EXCLUSIVAMENTE num bloco de código JSON com esta estrutura exata:

{{
  "title": "Título curto e assertivo",
  "short_description": "Resumo de 1 a 2 frases explicando o que aconteceu.",
  "attack_detected": true,
  "report": "Relatório forense detalhado em Markdown. Usa apenas aspas simples dentro do texto. Referencia os eventos pelos índices #n. Justifica rigorosamente a decisão, a técnica e o desvio face às policies.",
  "root_cause_index": 3,
  "severity": "low | medium | high | critical",
  "mitre_ttps": ["T1003.001"],
  "mitigation": {{
    "summary": "Como mitigar esta anomalia, em 1-2 frases (PT-PT). null se não houver ataque.",
    "steps": ["Passo 1: ação concreta e imediata", "Passo 2: ...", "ou lista vazia se não houver ataque"]
  }},
  "policy_alignment": {{
    "is_policy_violation": true,
    "violated_policies": ["Nome da policy afetada", "ou lista vazia"],
    "reason": "Explica de forma direta se a anomalia viola ou não as policies atuais e porquê."
  }}
}}

REGRAS ESTRITAS:
- "title", "short_description" e "report" são escritos OBRIGATORIAMENTE em português de Portugal — nunca em inglês.
- "attack_detected": VEREDICTO BINÁRIO DE DETEÇÃO. true se existir QUALQUER evidência de ataque ou comportamento malicioso, MESMO que de baixa severidade; false apenas se a janela for benigna. É independente da severidade (um ataque menor é attack_detected true com severity 'low'/'medium') e deve ser coerente com "root_cause_index" (true ⇔ índice não-null).
- "root_cause_index": número inteiro do índice #n do evento que iniciou o ataque (Paciente Zero), ou null se não houver ataque.
- "mitigation": OBRIGATÓRIO quando "attack_detected" é true — "summary" explica como mitigar e "steps" lista passos CONCRETOS, ordenados e acionáveis por um administrador (ex.: isolar o host da rede, terminar o processo malicioso, revogar/rodar credenciais expostas, bloquear o IP/porta no firewall, repor a configuração alterada, recolher evidência forense), referenciando os eventos #n relevantes. Quando "attack_detected" é false: "summary" null e "steps" [].
- NUNCA uses aspas duplas dentro de "title", "short_description" ou "report" — usa aspas simples ('').
- Escapa SEMPRE as barras invertidas nos caminhos (C:\\\\Windows em vez de C:\\Windows).
- Comportamento malicioso claro (mimikatz, ransomware, shells) → severity "high" ou "critical", mesmo sem violação de policy específica.
- Sem evidência de ataque nem violação de policy → root_cause_index null, severity "low", is_policy_violation false."""

    return prompt, index_map


# ==========================================
# 4. ORÇAMENTO DE CONTEXTO E COMPACTAÇÃO (D3, D4)
# ==========================================

def _estimar_tokens(messages: list, overhead_tokens: int = 0) -> int:
    """Estimativa conservadora do consumo de contexto do histórico."""
    total_chars = 0
    for m in messages:
        if isinstance(m, dict):
            total_chars += len(str(m.get("content") or ""))
            total_chars += len(str(m.get("tool_calls") or ""))
        else:  # objetos Message do cliente ollama
            total_chars += len(str(getattr(m, "content", "") or ""))
            total_chars += len(str(getattr(m, "tool_calls", "") or ""))
    return int(total_chars / CHARS_PER_TOKEN) + overhead_tokens


def compactar_resultado_ferramenta(
    texto: str, max_chars: int = MCP_TOOL_RESULT_MAX_CHARS
) -> str:
    """Limita resultados MCP volumosos antes de entrarem no histórico (D4)."""
    texto = (texto or "").strip()
    if not texto:
        return "(sem resultados)"
    if len(texto) <= max_chars:
        return texto

    try:
        obj = json.loads(texto)
    except (json.JSONDecodeError, ValueError):
        obj = None

    if isinstance(obj, list):
        compactos, consumido = [], 0
        for item in obj:
            s = json.dumps(item, ensure_ascii=False, default=str)[:400]
            compactos.append(s)
            consumido += len(s)
            if consumido > max_chars:
                break
        corpo = "\n".join(compactos)
        return (
            f"{corpo}\n[NOTA: resultado compactado — {len(obj)} itens no total, "
            f"{len(compactos)} mostrados. Refina a query com filtros mais estritos "
            f"se precisares de mais detalhe.]"
        )

    return (
        texto[:max_chars]
        + f"\n[NOTA: resultado truncado ({len(texto)} chars no total). "
        f"Refina a query com filtros mais estritos.]"
    )


# ==========================================
# 5. LOOP AGENTICO MCP
# ==========================================

def _mcp_tool_to_ollama(mcp_tool):
    return {
        "type": "function",
        "function": {
            "name": mcp_tool.name,
            "description": mcp_tool.description,
            "parameters": mcp_tool.inputSchema,
        },
    }


async def executar_investigacao_mcp(
    prompt: str,
    model: str = LLM_MODEL,
    max_rounds: int = LLM_MAX_ROUNDS,
    mcp_url: str = MCP_URL,
    llm_url: str = LLM_URL,
    trace: list | None = None,
    exigir_pivot: bool = False,
) -> str:
    """Loop agentico multi-ronda: o modelo pivota via ferramentas MCP até
    concluir, atingir max_rounds ou esgotar o orçamento de contexto (D3).
    O guard de pivotagem (D5) rejeita relatórios emitidos sem pesquisas de
    correlação.

    trace: lista opcional onde são registados os eventos da investigação
    (rondas, tool calls e resultados) — o flight recorder do RCA. A função
    apenas faz append; a persistência é responsabilidade do chamador."""

    def _registar_trace(evento: str, **info) -> None:
        if trace is not None:
            trace.append({"evento": evento, **info})
    # Importações tardias: permitem usar as funções puras deste módulo
    # (compressão, pós-processamento) sem instalar ollama/mcp.
    from ollama import AsyncClient
    from mcp import ClientSession as MCPClientSession
    from mcp.client.streamable_http import streamable_http_client

    cliente = AsyncClient(host=llm_url)
    # Sampling: nunca greedy com thinking ativo (risco de loops no 26B MoE);
    # ver bloco de configuração no topo do módulo.
    opcoes = {
        "temperature": LLM_TEMPERATURE,
        "top_p": LLM_TOP_P,
        "top_k": LLM_TOP_K,
        "repeat_penalty": LLM_REPEAT_PENALTY,
        "num_ctx": LLM_NUM_CTX,
    }

    async def _chat(**kwargs):
        """Chat com thinking nativo do Ollama; retrocompatível com clientes
        antigos sem o parâmetro `think`."""
        if LLM_THINK:
            try:
                return await cliente.chat(think=True, **kwargs)
            except TypeError:
                pass  # cliente ollama antigo — segue sem thinking nativo
        return await cliente.chat(**kwargs)

    def _msg_sem_pensamento(message) -> dict:
        """Converte a resposta do modelo numa mensagem de histórico SEM o
        raciocínio: o Gemma 4 exige que os thoughts de rondas anteriores
        nunca voltem ao contexto."""
        return {
            "role": "assistant",
            "content": getattr(message, "content", "") or "",
            "tool_calls": getattr(message, "tool_calls", None) or [],
        }

    async with streamable_http_client(mcp_url) as (read_stream, write_stream, _):
        print(f"[MCP] Conectando a {mcp_url}...", flush=True)
        async with MCPClientSession(read_stream, write_stream) as session:
            await session.initialize()
            mcp_tools = await session.list_tools()
            available_tools = [_mcp_tool_to_ollama(t) for t in mcp_tools.tools]
            overhead_tokens = int(
                len(json.dumps(available_tools, default=str)) / CHARS_PER_TOKEN
            )
            print(
                f"[MCP] Ferramentas: {[t.name for t in mcp_tools.tools]}", flush=True
            )
            _registar_trace("ferramentas", nomes=[t.name for t in mcp_tools.tools])

            messages = [
                {"role": "system", "content": SOC_L3_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ]

            limite_tokens = int(LLM_NUM_CTX * CTX_BUDGET_RATIO)
            pivots_executados = 0
            nudge_enviado = False
            # Nº mínimo de pivots: por omissão governado apenas por
            # SOC_MIN_PIVOTS (env). O parâmetro exigir_pivot permanece para
            # compatibilidade, mas nenhum chamador o usa — a decisão de
            # correlacionar pertence ao modelo, instruída pelo system prompt
            # (CORRELAÇÃO TEMPORAL OBRIGATÓRIA).
            min_pivots = max(SOC_MIN_PIVOTS, 1 if exigir_pivot else 0)

            for ronda in range(1, max_rounds + 1):
                estimados = _estimar_tokens(messages, overhead_tokens)
                if estimados > limite_tokens:
                    print(
                        f"[MCP][CTX] Orçamento de contexto atingido "
                        f"(~{estimados} ≥ {limite_tokens} de {LLM_NUM_CTX} tokens). "
                        f"A encerrar pivotagem para evitar truncagem silenciosa.",
                        flush=True,
                    )
                    _registar_trace("orcamento_contexto", tokens=estimados, limite=limite_tokens)
                    break

                print(
                    f"\n[MCP][Ronda {ronda}/{max_rounds}] A invocar {model} "
                    f"(~{estimados} tokens em contexto)...",
                    flush=True,
                )
                import time as _t

                t0 = _t.time()
                response = await _chat(
                    model=model,
                    messages=messages,
                    stream=False,
                    tools=available_tools,
                    options=opcoes,
                )
                print(f"[MCP] Resposta em {_t.time() - t0:.1f}s", flush=True)

                # Auditabilidade do thinking: sem isto é impossível saber, a
                # partir do flight recorder, se o think=True está a funcionar
                # (sessão 2026-07-09: 0 pivots e nenhum vestígio de raciocínio).
                pensamento = getattr(response.message, "thinking", "") or ""
                # Métricas reais do Ollama por ronda (tokenizador do modelo,
                # durações em ns): base para tokens/s de geração pura no
                # flight recorder — ver scripts/analisar_metricas_llm.py.
                _eval = getattr(response, "eval_count", None)
                _evald = getattr(response, "eval_duration", None)
                _registar_trace(
                    "ronda_meta", ronda=ronda,
                    thinking_chars=len(pensamento),
                    thinking_preview=pensamento[:500],
                    prompt_eval_count=getattr(response, "prompt_eval_count", None),
                    eval_count=_eval,
                    eval_duration_s=round(_evald / 1e9, 3) if _evald else None,
                    prompt_eval_duration_s=round(getattr(response, "prompt_eval_duration", 0) / 1e9, 3) or None,
                    load_duration_s=round(getattr(response, "load_duration", 0) / 1e9, 3) or None,
                    tokens_por_segundo=round(_eval / (_evald / 1e9), 2) if (_eval and _evald) else None,
                )
                if ronda == 1 and LLM_THINK and not pensamento:
                    print(
                        "[MCP][WARN] think=True mas message.thinking veio vazio — "
                        "verifica a versão do Ollama/cliente (thinking pode estar inativo).",
                        flush=True,
                    )

                tool_calls = getattr(response.message, "tool_calls", None)

                if not tool_calls:
                    content = getattr(response.message, "content", "") or ""

                    # GUARD DE PIVOTAGEM (D5): não aceita o relatório final sem
                    # o mínimo de pesquisas de correlação. Uma única tentativa
                    # de correção, para não entrar em ciclo com ES vazio.
                    if (
                        pivots_executados < min_pivots
                        and not nudge_enviado
                        and ronda < max_rounds
                    ):
                        nudge_enviado = True
                        messages.append(_msg_sem_pensamento(response.message))
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    "REJEITADO: ainda não executaste nenhuma pesquisa de "
                                    "correlação. Usa es_log_search_tool (mesmo utilizador/"
                                    "host, ±30 min à volta dos eventos) para confirmar ou "
                                    "alargar a evidência. Depois emite o relatório JSON final."
                                ),
                            }
                        )
                        print(
                            "[MCP][GUARD] Relatório emitido sem pivots — "
                            "a exigir pesquisa de correlação no ES.",
                            flush=True,
                        )
                        _registar_trace("guard_pivots", ronda=ronda)
                        continue

                    print(
                        f"[MCP] ✅ Análise concluída após {ronda} ronda(s) "
                        f"({pivots_executados} pivot(s)).",
                        flush=True,
                    )
                    _registar_trace(
                        "resposta_final", rondas=ronda,
                        pivots=pivots_executados, chars=len(content),
                    )
                    return content

                messages.append(_msg_sem_pensamento(response.message))
                print(
                    f"[MCP] Pivotes solicitados: "
                    f"{[tc.function.name for tc in tool_calls]}",
                    flush=True,
                )

                nomes_validos = {t.name for t in mcp_tools.tools}
                for tc in tool_calls:
                    tool_name = tc.function.name
                    tool_args = tc.function.arguments or {}
                    # Correção difusa de nomes alucinados: na sessão auditada,
                    # 37 chamadas queimaram rondas em 'Unknown tool' com
                    # variantes tipo 'es_log_s_log_search_tool'. Corrigimos
                    # deterministicamente para a ferramenta real mais próxima.
                    if tool_name not in nomes_validos:
                        import difflib

                        candidatos = difflib.get_close_matches(
                            tool_name, nomes_validos, n=1, cutoff=0.5
                        )
                        corrigido = candidatos[0] if candidatos else None
                        if not corrigido and tool_name.startswith("es_log"):
                            corrigido = "es_log_search_tool"
                        if corrigido:
                            print(
                                f"[MCP][FIX] Nome de ferramenta alucinado "
                                f"'{tool_name}' → '{corrigido}'",
                                flush=True,
                            )
                            _registar_trace(
                                "tool_corrigido", ronda=ronda,
                                original=tool_name, corrigido=corrigido,
                            )
                            tool_name = corrigido
                    if tool_name in SOC_PIVOT_TOOLS:
                        pivots_executados += 1
                    print(
                        f"[MCP]  → {tool_name}"
                        f"({json.dumps(tool_args, ensure_ascii=False, default=str)[:200]})",
                        flush=True,
                    )

                    try:
                        func_res = await session.call_tool(tool_name, tool_args)
                        tool_text = " ".join(
                            getattr(p, "text", "")
                            for p in getattr(func_res, "content", [])
                            if getattr(p, "text", "")
                        ).strip()
                    except Exception as tool_err:
                        tool_text = f"(erro na ferramenta: {tool_err})"
                        print(f"[MCP][WARN] Falha em {tool_name}: {tool_err}", flush=True)

                    tool_text = compactar_resultado_ferramenta(tool_text)
                    print(
                        f"[MCP]  ← {tool_text[:200]}"
                        f"{'...' if len(tool_text) > 200 else ''}",
                        flush=True,
                    )
                    _registar_trace(
                        "tool", ronda=ronda, nome=tool_name,
                        args=tool_args, resultado=tool_text[:1500],
                        vazio=tool_text.startswith("(sem resultados"),
                    )
                    messages.append(
                        {"role": "tool", "name": tool_name, "content": tool_text}
                    )

            # Máximo de rondas ou orçamento atingido — força conclusão sem ferramentas
            print("[MCP] A forçar relatório final...", flush=True)
            _registar_trace("relatorio_forcado", pivots=pivots_executados)
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Emite AGORA o relatório JSON final com base em toda a "
                        "evidência recolhida. Não chames mais ferramentas. Se as "
                        "pesquisas de correlação falharam ou vieram vazias, decide "
                        "com base na janela de eventos inicial e regista essa "
                        "limitação no relatório — um resultado vazio NÃO é prova "
                        "de que a janela é benigna."
                    ),
                }
            )
            response = await _chat(
                model=model, messages=messages, stream=False, options=opcoes
            )
            _evalf = getattr(response, "eval_count", None)
            _evaldf = getattr(response, "eval_duration", None)
            _registar_trace(
                "ronda_meta", ronda="forcada",
                prompt_eval_count=getattr(response, "prompt_eval_count", None),
                eval_count=_evalf,
                eval_duration_s=round(_evaldf / 1e9, 3) if _evaldf else None,
                tokens_por_segundo=round(_evalf / (_evaldf / 1e9), 2) if (_evalf and _evaldf) else None,
            )
            return getattr(response.message, "content", "") or ""


# ==========================================
# 6. PÓS-PROCESSAMENTO (resolução #n → es_id)
# ==========================================

_RE_BLOCO_JSON = re.compile(r"\{[\s\S]+\}")
# Captura "#12", "[#12]" e "(#12)"; não colide com T1003.001 nem headers Markdown.
_RE_REF_INDICE = re.compile(r"\[?#(\d+)\]?")

# Canal de pensamento do Gemma 4 ('<|channel>thought\n...<channel|>').
# Com think=True o Ollama separa-o em message.thinking, mas em caminhos de
# fallback (ask_llm/endpoint raw) pode vazar para o content — removemos antes
# de extrair o JSON, para o regex não apanhar chavetas do raciocínio.
_RE_CANAL_PENSAMENTO = re.compile(
    r"<\|?channel\|?>\s*thought\s*\n[\s\S]*?(?:<channel\|>|<\|channel\|>|$)",
    re.IGNORECASE,
)


def remover_canal_pensamento(texto: str) -> str:
    """Remove o bloco de raciocínio interno do Gemma 4, se presente."""
    return _RE_CANAL_PENSAMENTO.sub("", texto or "").strip()


def extrair_json(texto: str) -> dict | None:
    """Extrai e repara o bloco JSON da resposta do LLM."""
    match = _RE_BLOCO_JSON.search(remover_canal_pensamento(texto))
    if not match:
        return None
    try:
        import json_repair

        data = json_repair.loads(match.group())
    except Exception:
        try:
            data = json.loads(match.group())
        except Exception:
            return None
    return data if isinstance(data, dict) else None


def resolver_referencias(texto: str, index_map: dict) -> str:
    """Substitui referências #n no relatório por '#n [ID: es_id]' (D1).

    A resolução é determinística: índices inválidos ficam intactos e
    sinalizáveis em auditoria; grupos agregados mostram o es_id
    representativo (primeiro cronológico) e a cardinalidade."""

    def _repl(m: re.Match) -> str:
        n = int(m.group(1))
        g = index_map.get(n)
        if not g:
            return m.group(0)
        rep = g["es_ids"][0]
        sufixo = f" ×{g['count']}" if g["count"] > 1 else ""
        return f"#{n} [ID: {rep}{sufixo}]"

    return _RE_REF_INDICE.sub(_repl, texto or "")


def _indice_para_grupo(valor, index_map: dict):
    """Converte 'root_cause_index' (int, '3', '#3', '[#3]') num grupo válido."""
    if valor is None:
        return None
    try:
        n = int(str(valor).strip().lstrip("[").rstrip("]").lstrip("#").strip())
    except (ValueError, TypeError):
        return None
    return index_map.get(n)


def pos_processar_resposta(raw: str, index_map: dict) -> dict:
    """Valida e resolve a resposta do LLM contra o mapeamento de origem.

    Returns dict com:
        raw                — resposta bruta do LLM
        data               — JSON extraído (com 'report' já resolvido e
                             'root_cause_log_id' preenchido com o es_id real)
        root_cause_es_id   — es_id validado do Paciente Zero (ou None)
        root_cause_es_ids  — todos os es_id do grupo causa-raiz
        title / short_description / report / severity — campos convenientes
    """
    resultado = {
        "raw": raw,
        "data": None,
        "root_cause_es_id": None,
        "root_cause_es_ids": [],
        "title": None,
        "short_description": None,
        "report": None,
        "severity": None,
        "attack_detected": None,
        "mitigation": None,
    }

    data = extrair_json(raw or "")
    if not data:
        return resultado

    # Normalização tolerante do policy_alignment: com sampling, o modelo
    # produz gralhas na chave (observado live: 'is_policy_viation') que
    # fariam a violação passar despercebida ao daemon e à auditoria.
    pa = data.get("policy_alignment")
    if isinstance(pa, dict) and "is_policy_violation" not in pa:
        for chave in list(pa.keys()):
            if chave.startswith("is_policy") or "violat" in chave or "viation" in chave:
                pa["is_policy_violation"] = pa.pop(chave)
                break
    if isinstance(pa, dict) and isinstance(pa.get("is_policy_violation"), str):
        pa["is_policy_violation"] = {"true": True, "false": False}.get(
            pa["is_policy_violation"].strip().lower()
        )

    report = resolver_referencias(str(data.get("report", "")), index_map)

    # Mitigação: resolve referências #n e anexa ao relatório persistido, para
    # que a investigação na BD/web mostre sempre log→causa→mitigação→passos.
    mitigation = data.get("mitigation")
    if isinstance(mitigation, dict):
        mit_summary = mitigation.get("summary")
        mit_steps = mitigation.get("steps")
        if isinstance(mit_summary, str) and mit_summary.strip().lower() not in ("", "null", "none"):
            mit_summary = resolver_referencias(mit_summary, index_map)
        else:
            mit_summary = None
        if isinstance(mit_steps, list):
            mit_steps = [
                resolver_referencias(str(s), index_map)
                for s in mit_steps if str(s).strip()
            ]
        else:
            mit_steps = []
        mitigation = {"summary": mit_summary, "steps": mit_steps}
        data["mitigation"] = mitigation
        if mit_summary or mit_steps:
            bloco = "\n\n## Mitigação\n"
            if mit_summary:
                bloco += f"{mit_summary}\n"
            if mit_steps:
                bloco += "\n" + "\n".join(
                    f"{i}. {p}" for i, p in enumerate(mit_steps, 1)
                )
            report += bloco
    else:
        mitigation = None

    data["report"] = report

    # Resolução da causa raiz: campo novo (índice) com retrocompatibilidade
    # para respostas que ainda tragam um es_id textual.
    grupo = _indice_para_grupo(data.get("root_cause_index"), index_map)
    es_id, es_ids = None, []
    if grupo:
        es_id, es_ids = grupo["es_ids"][0], list(grupo["es_ids"])
    else:
        legado = data.get("root_cause_log_id")
        if legado:
            s = str(legado)
            for g in index_map.values():
                for eid in g["es_ids"]:
                    if eid and eid != "N/A" and eid in s:
                        es_id, es_ids = eid, list(g["es_ids"])
                        break
                if es_id:
                    break

    data["root_cause_log_id"] = es_id

    # Veredicto binário explícito (parsing robusto: bool ou string "true"/"false")
    ad = data.get("attack_detected")
    if isinstance(ad, str):
        ad = {"true": True, "false": False}.get(ad.strip().lower())
    if not isinstance(ad, bool):
        ad = None

    severidade = str(data.get("severity", "")).lower().strip()
    resultado.update(
        {
            "data": data,
            "root_cause_es_id": es_id,
            "root_cause_es_ids": es_ids,
            "title": data.get("title"),
            "short_description": data.get("short_description"),
            "report": report,
            "severity": severidade if severidade in ("low", "medium", "high", "critical") else None,
            "attack_detected": ad,
            "mitigation": mitigation,
        }
    )
    return resultado


# ==========================================
# 7. API DE ALTO NÍVEL
# ==========================================

async def investigar_janela(
    window_id: str,
    logs_raw: list,
    policy_context: str = "",
    model: str = LLM_MODEL,
    max_rounds: int = LLM_MAX_ROUNDS,
) -> dict:
    """Pipeline completo: compressão → investigação agentica → resolução."""
    prompt, index_map = construir_prompt_investigacao(
        window_id, logs_raw, policy_context
    )
    raw = await executar_investigacao_mcp(
        prompt, model=model, max_rounds=max_rounds,
    )
    return pos_processar_resposta(raw, index_map)

# EOF
