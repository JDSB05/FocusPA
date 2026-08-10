"""
adaptador_optc.py — converte eCAR (OpTC corrigido) no CSV que a ingestão espera
================================================================================

    python migracao/adaptador_optc.py --tars D:/optc --saida D:/optc/empresa_optc \
        --hosts 0201 0402 0660 --dias 2019-09-18 2019-09-23

Porquê um adaptador e não tocar na ingestão: a ingestão do `migracao/` deteta
colunas de *esquemas tabulares* (CSV/JSON com campos Sysmon); o eCAR é um esquema
objeto-ação com os campos úteis dentro de `properties`, e as 22 assinaturas ATT&CK
e o prompt do RCA estão escritos contra EventID e nomes de campo do Sysmon
(`event_id='8'`, `ImageLoaded`, ...). Converter uma vez à entrada mantém TODO o
resto do pipeline intacto e comparável com o LMD.

Mapeamento objeto-ação → EventID Sysmon (só o que o pipeline consome):

  PROCESS CREATE        → 1   Image, CommandLine, ParentImage, User
  SHELL   COMMAND       → 1   Image (o shell), CommandLine = payload do comando
  FLOW    START/MESSAGE → 3   DestinationIp/Port (só direção outbound tem dest)
  MODULE  LOAD          → 7   ImageLoaded = properties.image_path; Image = ator
  THREAD  REMOTE_CREATE → 8   SourceImage = ator, TargetImage = processo alvo
  PROCESS OPEN          → 10  SourceImage = ator, TargetImage = alvo
  FILE    CREATE/WRITE/RENAME/DELETE/MODIFY → 11  TargetFilename
  REGISTRY ADD/EDIT/REMOVE → 13  TargetObject = key, Details = value/data

  Fora: FILE READ, FLOW OPEN, THREAD CREATE/TERMINATE, PROCESS TERMINATE — o
  Sysmon de produção não os regista (o LMD não os tem) e mantê-los mudaria a
  distribuição de EventID face ao domínio em que o prompt foi validado.

O ator (que processo fez a ação) vem por `actorID`; o mapa UUID→image_path é
construído na 1.ª passagem com os PROCESS CREATE do próprio ficheiro (objectID).

Rótulo: Label=1 se o `id` do evento estiver no ground truth corrigido do host
(labelling/host/ground_truths/ground_truth_corrected_sc*_evts_sysclient0XXX.json.gz).
Vazio = "0" (convenção herdada da ingestão do LMD).
"""

import argparse
import csv
import glob
import gzip
import json
import os
import sys
import tarfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")

COLUNAS = ["EventID", "Computer", "Image", "OriginalFileName", "CommandLine", "User",
           "IntegrityLevel", "ParentImage", "ParentCommandLine", "DestinationIp",
           "DestinationPort", "ImageLoaded", "SourceImage", "TargetImage",
           "GrantedAccess", "TargetFilename", "TargetObject", "Details", "PipeName",
           "QueryName", "Label", "SystemTime"]

# Alinhado com o que o Sysmon de produção REGISTA (validado no 0202, dia 23):
# FLOW MESSAGE (74% do volume) fora — o EID 3 do Sysmon é o início da ligação,
# não cada mensagem; FILE WRITE/MODIFY fora — o EID 11 é FileCreate. Manter tudo
# multiplicaria a densidade sem equivalente no domínio onde o prompt foi validado.
MAPA = {
    ("PROCESS", "CREATE"): 1, ("SHELL", "COMMAND"): 1,
    ("FLOW", "START"): 3,
    ("MODULE", "LOAD"): 7, ("THREAD", "REMOTE_CREATE"): 8,
    ("PROCESS", "OPEN"): 10,
    ("FILE", "CREATE"): 11, ("FILE", "RENAME"): 11, ("FILE", "DELETE"): 11,
    ("REGISTRY", "ADD"): 13, ("REGISTRY", "EDIT"): 13, ("REGISTRY", "REMOVE"): 13,
}

# O Sysmon EID 10 vem sempre filtrado a alvos sensíveis na configuração (senão
# afoga tudo — 294 813 opens benignos num host-dia medidos); é também o único
# uso que as assinaturas fazem dele (lsass → mimikatz).
ALVOS_EID10 = ("lsass", "winlogon", "csrss", "services.exe")

# EID 3: medido no 0202 (dia 23): 2 246 597 eventos, 311 fluxos distintos — 95% é
# multicast/broadcast re-emitido. O Sysmon regista a ligação uma vez e as configs de
# produção excluem multicast; reproduz-se isso: exclusão + dedup por 5 minutos,
# aplicada de forma UNIFORME (sem olhar ao Label, para não enviesar as janelas).
PORTOS_RUIDO = {"5355", "5353", "137", "138", "1900", "67", "68", "123"}


# ---------------------------------------------------------------------------
# Limite dos campos de texto livre (2026-08-01) — medido, não estético
# ---------------------------------------------------------------------------
# O eCAR entrega em `payload` o texto INTEGRAL do ScriptBlock logging do PowerShell,
# que a emulação (PowerShell Empire) produz aos milhares de caracteres. Copiá-lo
# inteiro para CommandLine cria um artefacto que não existe em Sysmon real: lá o
# ScriptBlock vai para outro canal (Microsoft-Windows-PowerShell/Operational), não
# para o EventID 1.
#
# Consequência medida: as janelas de ataque ficavam com 585 a 1115 caracteres por
# evento contra 70 das benignas, e o simples número de caracteres separava as
# classes com AUC 0,975 — mais do que qualquer modelo treinado. Ver
# `analises/artefacto_comprimento_optc.md`.
#
# `OPTC_MAX_TEXTO=0` desliga o limite (para reproduzir o comportamento antigo).
MAX_TEXTO = int(os.getenv("OPTC_MAX_TEXTO", "150"))
CAMPOS_TEXTO_LIVRE = ("CommandLine", "ParentCommandLine", "Details")


def limitar_texto_livre(reg):
    """Trunca os campos de texto livre. Preserva o início, que é onde a intenção
    está (`powershell -enc ...`, `rundll32 x.dll,#1`); o que se corta é a cauda."""
    if MAX_TEXTO <= 0:
        return reg
    for campo in CAMPOS_TEXTO_LIVRE:
        v = reg.get(campo)
        if isinstance(v, str) and len(v) > MAX_TEXTO:
            reg[campo] = v[:MAX_TEXTO]
    return reg


def _fluxo_ruido(ip, porto):
    if porto in PORTOS_RUIDO:
        return True
    if ip.startswith(("224.", "239.", "ff02:", "ff01:")) or ip.endswith(".255"):
        return True
    return False


import re

_RE_OFFSET = re.compile(r"([+-]\d{2}:?\d{2}|Z)$")


def normalizar_ts(ts):
    """'2019-09-23T00:00:00.099-04:00' → '2019-09-23 00:00:00.099000'.

    O mapping do índice só aceita 'yyyy-MM-dd HH:mm:ss[.SSS|.SSSSSS]' sem fuso
    (o LMD não tinha fuso e todo o pipeline herda esse formato). O offset é
    constante no OpTC (-04:00), por isso descartá-lo preserva a ordem.
    """
    if not ts:
        return "0"
    ts = _RE_OFFSET.sub("", ts.replace("T", " "))
    if "." in ts:
        base, frac = ts.split(".", 1)
        ts = f"{base}.{frac[:6].ljust(6, '0')}"
    return ts


def limpar_caminho(p):
    """\\Device\\HarddiskVolume1\\Windows\\... → C:\\Windows\\... (forma Sysmon)."""
    if not p:
        return "0"
    for i in range(1, 10):
        pref = f"\\Device\\HarddiskVolume{i}"
        if p.startswith(pref):
            return "C:" + p[len(pref):]
    return p


def carregar_verdade(pasta_gt, host_num):
    """Conjunto de UUIDs maliciosos do host, juntando todos os cenários."""
    ids = set()
    for fp in glob.glob(str(Path(pasta_gt) /
                        f"ground_truth_corrected_sc*_evts_sysclient0{host_num}.json.gz")):
        with gzip.open(fp, "rt", encoding="utf-8") as f:
            for linha in f:
                try:
                    ids.add(json.loads(linha)["id"])
                except Exception:
                    continue
    return ids


def converter_ficheiro(fp_gz, ids_maus, escritor):
    """Duas passagens: 1) UUID processo→imagem; 2) conversão. Devolve (n, n_maus)."""
    procs = {}
    with gzip.open(fp_gz, "rt", encoding="utf-8") as f:
        for linha in f:
            try:
                e = json.loads(linha)
            except Exception:
                continue
            if e.get("object") == "PROCESS" and e.get("action") == "CREATE":
                img = limpar_caminho(e.get("properties", {}).get("image_path", ""))
                if e.get("objectID"):
                    procs[e["objectID"]] = img

    n = maus = 0
    fluxos_vistos = set()
    with gzip.open(fp_gz, "rt", encoding="utf-8") as f:
        for linha in f:
            try:
                e = json.loads(linha)
            except Exception:
                continue
            eid = MAPA.get((e.get("object"), e.get("action")))
            if eid is None:
                continue
            p = e.get("properties", {})
            ator = procs.get(e.get("actorID"), "0")
            reg = dict.fromkeys(COLUNAS, "0")
            reg["EventID"] = eid
            reg["Computer"] = e.get("hostname", "0")
            reg["User"] = e.get("principal") or "0"
            reg["SystemTime"] = normalizar_ts(e.get("timestamp"))
            reg["Label"] = 1 if e.get("id") in ids_maus else 0

            if eid == 1:
                reg["Image"] = limpar_caminho(p.get("image_path")) if \
                    e["object"] == "PROCESS" else ator
                reg["CommandLine"] = p.get("command_line") or p.get("payload") or "0"
                reg["ParentImage"] = limpar_caminho(p.get("parent_image_path", "")) or ator
            elif eid == 3:
                ip = str(p.get("dest_ip", "0")); porto = str(p.get("dest_port", "0"))
                if _fluxo_ruido(ip, porto):
                    continue
                ts = e.get("timestamp") or ""
                balde = (ator, ip, porto, ts[:14], int(ts[14:16] or 0) // 5)
                if balde in fluxos_vistos:
                    continue
                fluxos_vistos.add(balde)
                reg["Image"] = ator
                reg["DestinationIp"] = ip
                reg["DestinationPort"] = porto
            elif eid == 7:
                reg["Image"] = ator
                reg["ImageLoaded"] = limpar_caminho(p.get("image_path", ""))
            elif eid in (8, 10):
                # EID 8 sem ator resolvido = thread do kernel/System; o Sysmon
                # atribui sempre o processo de origem e não regista essas (medido:
                # 18 323 de 26 000 EID 8 benignos/dia tinham origem '0'/System).
                if eid == 8 and (ator == "0" or ator.lower().endswith("\\system")
                                 or ator.lower() == "system"):
                    continue
                alvo = limpar_caminho(p.get("image_path", "")) or \
                    procs.get(e.get("objectID"), "0")
                if eid == 10 and not any(a in alvo.lower() for a in ALVOS_EID10):
                    continue
                reg["SourceImage"] = ator
                reg["TargetImage"] = alvo
                if eid == 10:
                    reg["GrantedAccess"] = p.get("requested_access", "0")
            elif eid == 11:
                reg["Image"] = ator
                reg["TargetFilename"] = limpar_caminho(p.get("file_path", ""))
            elif eid == 13:
                reg["Image"] = ator
                reg["TargetObject"] = p.get("key", "0")
                reg["Details"] = str(p.get("value", "0"))[:200]

            escritor.writerow(limitar_texto_livre(reg))
            n += 1
            maus += reg["Label"]
    return n, maus


def extrair_do_tar(tar_path, hosts, destino):
    """Extrai só os ficheiros dos hosts pedidos (membro por membro, sem listar tudo)."""
    extraidos = []
    alvo = {f"sysclient0{h}" for h in hosts}
    with tarfile.open(tar_path) as t:
        for m in t:
            if any(a in m.name for a in alvo) and m.name.endswith(".json.gz"):
                t.extract(m, destino, filter="data")
                extraidos.append(Path(destino) / m.name)
    return extraidos


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tars", required=True, help="pasta com os YYYY-MM-DD.tar")
    ap.add_argument("--saida", required=True, help="pasta dos CSV finais")
    ap.add_argument("--gt", default=r"D:\optc\a_new_hope_for_darpa_optc\labelling\host\ground_truths")
    ap.add_argument("--hosts", nargs="+", required=True, help="ex.: 201 402 660 (3 dígitos)")
    ap.add_argument("--dias", nargs="+", required=True, help="ex.: 2019-09-18 2019-09-23")
    args = ap.parse_args()

    saida = Path(args.saida); saida.mkdir(parents=True, exist_ok=True)
    cache = saida / "_ecar"; cache.mkdir(exist_ok=True)

    for dia in args.dias:
        tar_path = Path(args.tars) / f"{dia}.tar"
        if not tar_path.exists():
            print(f"[aviso] falta {tar_path}, dia saltado"); continue
        print(f"== {dia}: a extrair {len(args.hosts)} hosts do tar ==", flush=True)
        ficheiros = extrair_do_tar(tar_path, args.hosts, cache)
        print(f"   {len(ficheiros)} ficheiros extraídos")
        for fp in ficheiros:
            host_num = fp.name.split("sysclient0")[1].split(".")[0]
            ids_maus = carregar_verdade(args.gt, host_num)
            csv_out = saida / f"sysclient0{host_num}_{dia}.csv"
            with open(csv_out, "w", newline="", encoding="utf-8") as g:
                w = csv.DictWriter(g, fieldnames=COLUNAS)
                w.writeheader()
                n, maus = converter_ficheiro(fp, ids_maus, w)
            print(f"   sysclient0{host_num} {dia}: {n} eventos ({maus} Label 1)", flush=True)
    print("concluído.")


if __name__ == "__main__":
    main()
