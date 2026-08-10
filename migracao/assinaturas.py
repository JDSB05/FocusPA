"""
assinaturas.py — o que conta como evidência dura de ataque
===========================================================

PARA QUE SERVE
--------------
O veredicto do investigador não é aceite como rótulo de treino só porque ele o produziu:
exige-se que exista, no bloco de eventos da janela, uma assinatura reconhecível de uma
técnica MITRE ATT&CK. Esta lista é esse árbitro.

PORQUÊ UMA LISTA E NÃO O JUÍZO DO MODELO
-----------------------------------------
Porque o modelo vê a mesma janela que o aluno vai treinar. Aceitar o seu veredicto sem
corroboração seria ensinar o aluno a imitar os enganos do professor. A auditoria de
2026-07-24 mostrou o poder discriminante desta abordagem: das 37 janelas que o
investigador confirmou contra o rótulo do conjunto, 36 tinham assinatura dura real.

AS DUAS METADES
---------------
As primeiras dez são as do `scripts/auditoria/auditar_fp_rca.py`, o auditor que produziu esse
número e a tabela de controlo da dissertação. **Se forem alteradas ali, têm de ser
alteradas aqui** — são a mesma definição de evidência e divergirem tornaria os dois
resultados incomparáveis.

As doze seguintes foram acrescentadas para a migração. O critério de inclusão foi o
mesmo em todas: técnica documentada em ATT&CK, reconhecível por um padrão estável nos
campos do evento, e **genérica de Windows** — se uma assinatura só valesse neste
conjunto de dados, o rotulador não migrava para organização nenhuma, que é precisamente
o que se pretende evitar.

PORQUÊ NÃO OUTRAS
-----------------
Ficaram de fora padrões de alta frequência e baixa especificidade (`svchost.exe`,
`powershell.exe` sem argumentos suspeitos, ligações à porta 443), porque marcariam
telemetria de rotina como evidência e destruiriam o valor probatório do filtro. Ficaram
também de fora os `Hashes`, por não existir base de indicadores de compromisso para os
confrontar.
"""

import re

# --- as dez do auditor da dissertação (manter sincronizadas) -----------------
ASSINATURAS_BASE = [
    ("mimikatz", re.compile(r"mimikatz|sekurlsa|gentilkiwi", re.I),
     "T1003 dump de credenciais"),
    ("lsass dump", re.compile(r"lsass\.exe.{0,160}(?:Access:\s*0x1010|0x1410|GrantedAccess)",
                              re.I | re.S), "T1003.001 acesso a LSASS"),
    ("porta 4444", re.compile(r"Dest(?:ination)?[^\n]{0,40}:4444\b", re.I),
     "T1571 canal C2 em porta suspeita"),
    ("PSTools/PsExec", re.compile(r"psexec|psexesvc|PSEXESVC\.exe", re.I),
     "T1569.002 execução remota"),
    ("CreateRemoteThread", re.compile(r"EventID 8\b|CreateRemoteThread", re.I),
     "T1055 injeção de código"),
    ("wevtutil clear", re.compile(r"wevtutil\s+(?:cl|clear-log)", re.I),
     "T1070.001 limpeza de registos"),
    ("eventvwr bypass", re.compile(r"eventvwr\.exe", re.I),
     "T1548.002 elevação sem pedido de consentimento"),
    ("mstsc/RDP", re.compile(r"mstsc\.exe|Dest[^\n]{0,40}:3389\b", re.I),
     "T1021.001 movimento lateral por RDP"),
    ("procdump lsass", re.compile(r"procdump.{0,60}lsass", re.I | re.S),
     "T1003.001 extração de memória do LSASS"),
    ("powershell codificado",
     re.compile(r"powershell[^\n]{0,80}(?:-enc\b|-EncodedCommand)", re.I),
     "T1059.001 comando ofuscado"),
]

# --- as doze acrescentadas para a migração -----------------------------------
ASSINATURAS_EXTRA = [
    ("WinRM remoto", re.compile(r"wsmprovhost\.exe|winrshost\.exe", re.I), "T1021.006"),
    ("WMI exec", re.compile(r"ParentImage[^\n|]{0,80}WmiPrvSE\.exe[^\n]{0,200}?"
                            r"(?:cmd\.exe|powershell\.exe)", re.I), "T1047"),
    ("comsvcs MiniDump",
     re.compile(r"comsvcs\.dll[^\n]{0,60}MiniDump|MiniDump[^\n]{0,40}full", re.I),
     "T1003.001"),
    ("certutil descarga",
     re.compile(r"certutil[^\n]{0,80}(?:-urlcache|-decode|-f\s+-split)", re.I), "T1105"),
    ("bitsadmin", re.compile(r"bitsadmin[^\n]{0,60}/transfer", re.I), "T1197"),
    ("apagar cópias sombra",
     re.compile(r"vssadmin[^\n]{0,60}delete\s+shadows|wbadmin[^\n]{0,40}delete", re.I),
     "T1490"),
    ("schtasks remoto",
     re.compile(r"schtasks[^\n]{0,80}(?:/s\s+\\\\|/ru\s+system)", re.I), "T1053.005"),
    ("serviço remoto", re.compile(r"sc\.exe[^\n]{0,40}\\\\|net\s+use\s+\\\\", re.I),
     "T1021.002"),
    ("rundll32 por ordinal", re.compile(r"rundll32[^\n]{0,80}\.dll\s*,\s*#\d+", re.I),
     "T1218.011"),
    ("regsvr32 scrobj",
     re.compile(r"regsvr32[^\n]{0,80}(?:/i:http|scrobj\.dll)", re.I), "T1218.010"),
    ("ntds.dit", re.compile(r"ntdsutil|esentutl[^\n]{0,60}ntds\.dit", re.I), "T1003.003"),
    ("powershell oculto",
     re.compile(r"powershell[^\n]{0,80}(?:-w\s+hidden|-nop\b|DownloadString|IEX\s*\()",
                re.I), "T1059.001"),
]

# Acrescentadas 2026-07-30 a partir do OpTC/PowerShell Empire. São IoC canónicos de
# execução em memória, não particularidades deste ambiente — o critério de inclusão foi
# a taxa-base medida em 2,14 M eventos benignos: todas dão ZERO. (Duas candidatas da
# mesma lista foram REJEITADAS por isso mesmo: "credenciais" — lsass/credential — dá
# 0,80 % de base, e "beacon sleep+random" não casa nada.)
ASSINATURAS_MEMORIA = [
    ("IEX/download",
     re.compile(r"iex\b|invoke-expression|downloadstring|downloadfile|"
                r"net\.webclient", re.I), "T1059.001"),
    ("base64 na linha de comando",
     re.compile(r"frombase64string|-enc\b|-encodedcommand", re.I), "T1027"),
    ("reflexão .NET",
     re.compile(r"reflection\.assembly|getprocaddress|virtualalloc|"
                r"memorystream", re.I), "T1055.001"),
    ("descoberta de domínio",
     re.compile(r"get-netuser|get-netcomputer|get-domain|adsisearcher", re.I), "T1087"),
    ("execução remota WMI",
     re.compile(r"win32_process|invoke-wmimethod|new-service", re.I), "T1047"),
    ("desofuscação em memória",
     re.compile(r"deflatestream|gzipstream", re.I), "T1140"),
]

TODAS = ASSINATURAS_BASE + ASSINATURAS_EXTRA + ASSINATURAS_MEMORIA

# Exclusão explícita por domínio de telemetria, via ASSINATURAS_EXCLUIR="nome,nome".
# Motivo (medido 2026-07-30, OpTC/eCAR): o THREAD REMOTE_CREATE é rotina benigna no
# eCAR (~7 000/dia/host mesmo após filtrar kernel) ao contrário do Sysmon, onde o
# EID 8 quase só aparece em injeção real. Uma assinatura só é "evidência dura" se a
# taxa-base benigna for ~0 — no OpTC a CreateRemoteThread não cumpre isso.
import os as _os
_excluir = {n.strip() for n in _os.environ.get("ASSINATURAS_EXCLUIR", "").split(",") if n.strip()}
if _excluir:
    TODAS = [a for a in TODAS if a[0] not in _excluir]

# Campos do evento onde as assinaturas são procuradas. NUNCA o texto do prompt: as
# expressões casariam no texto das instruções (armadilha medida — `wevtutil` aparecia
# em 589/589 prompts mas apenas em 75 blocos de eventos).
CAMPOS_EVENTO = ("EventID", "Image", "CommandLine", "TargetObject", "TargetFilename",
                 "GrantedAccess", "DestinationPort", "DestinationIp", "ImageLoaded",
                 "ParentImage", "ParentCommandLine", "Details", "PipeName")


def texto_dos_eventos(logs_raw):
    """Concatena apenas os campos do evento, para as assinaturas serem procuradas ali."""
    return "\n".join(
        " | ".join(f"{k} {v}" for k, v in log.items()
                   if k in CAMPOS_EVENTO and str(v) not in ("", "0", "None", "nan"))
        for log in logs_raw)


def procurar(logs_raw):
    """Nomes das assinaturas presentes no bloco de eventos da janela."""
    texto = texto_dos_eventos(logs_raw)
    return [nome for nome, rx, _ in TODAS if rx.search(texto)]
