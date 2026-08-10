"""
ingestao.py — FASE 0: de uma pasta de logs em bruto para janelas do Focuspa
============================================================================

O QUE FAZ
---------
Recebe um diretório com os logs da empresa nova (CSV, JSON ou JSONL, recursivamente),
descobre sozinho que colunas são o quê, e produz o CSV de janelas no formato exato do
projeto: 128 eventos por janela, por anfitrião, em ordem cronológica.

PORQUE ASSIM
------------
- **Deteção automática de colunas**: cada organização exporta o Sysmon com nomes
  diferentes (`Computer`, `host.name`, `winlog.computer_name`). Fixar um esquema
  obrigaria a escrever um adaptador por cliente; a tabela de sinónimos resolve os casos
  comuns e o resumo diz sempre que colunas encontrou, para o erro ser visível e não
  silencioso.
- **Janela por anfitrião e cronológica**: uma janela tem de ser uma história causal de
  UMA máquina (P2 do `gerar_janelas_lmd.py`). Misturar máquinas destrói o sinal
  sequencial.
- **Serialização importada da produção**: o texto de cada evento é gerado pela mesma
  função que o daemon usa, para o modelo ver em produção o que viu no treino.
- **Assinatura semântica gravada já aqui**: é calculada sobre o dicionário em bruto
  (onde estão os campos forenses), porque depois de o evento virar texto já não se
  consegue reconstruir. É ela que permite deduplicar a fila de rotulagem na fase 4 —
  a maior poupança de GPU de todo o processo.

PORQUE NÃO
----------
- EVTX não é suportado neste protótipo: exigia `python-evtx` e a conversão é trabalho
  do collector (Winlogbeat/Splunk UF), não deste código. Exportar para JSONL é o
  caminho normal e é suportado.
- Não há inferência de rótulos aqui. Se existir uma coluna `Label`, é guardada **apenas
  para validação** e nenhum passo a jusante a lê.
"""

import hashlib
import json
from pathlib import Path

import pandas as pd

from comum import (SEP, TAM_JANELA, PASSO, MIN_PARCIAL, LIMITE_EVENTO,
                   assinatura_evento, janelas_referencia, limitar_evento,
                   serializar_evento)

EXTENSOES = {".csv", ".json", ".jsonl", ".ndjson", ".log"}

# Sinónimos por campo canónico. A comparação é feita em minúsculas e ignorando
# prefixos com pontos (winlog.event_data.Image -> image).
SINONIMOS = {
    "Computer": ["computer", "computer_name", "computername", "hostname", "host",
                 "host.name", "machinename", "agent.name", "beat.hostname"],
    "SystemTime": ["systemtime", "@timestamp", "timestamp", "utctime", "timecreated",
                   "event_time", "time", "eventtime", "_time"],
    "EventID": ["eventid", "event_id", "eventcode", "event.code", "id"],
    "Image": ["image", "process_path", "process.executable", "sourceimage"],
    "CommandLine": ["commandline", "command_line", "process.command_line", "cmdline"],
    "TargetObject": ["targetobject", "registry.path"],
    "TargetFilename": ["targetfilename", "file.path", "filename"],
    "Label": ["label", "is_attack", "malicious"],
    "Channel": ["channel", "winlog.channel", "log_name", "source_name"],
    # campos que só entram na assinatura semântica (não na frase do modelo)
    "User": ["user", "user.name", "subjectusername"],
    "ParentImage": ["parentimage", "process.parent.executable"],
    "ParentCommandLine": ["parentcommandline", "process.parent.command_line"],
    "GrantedAccess": ["grantedaccess"],
    "QueryName": ["queryname", "dns.question.name"],
    "Details": ["details"],
    "DestinationIp": ["destinationip", "destination.ip"],
    "DestinationPort": ["destinationport", "destination.port"],
    "PipeName": ["pipename"],
    "IntegrityLevel": ["integritylevel"],
    "ImageLoaded": ["imageloaded", "dll.path"],
    "OriginalFileName": ["originalfilename", "process.pe.original_file_name"],
    "TargetImage": ["targetimage"],
    "SourceImage": ["sourceimage"],
}


def _normalizar(nome):
    return str(nome).strip().lower().split(".")[-1]


def mapear_colunas(colunas):
    """Descobre que coluna do ficheiro corresponde a cada campo canónico."""
    disponivel = {}
    for col in colunas:
        disponivel.setdefault(_normalizar(col), col)
        disponivel.setdefault(str(col).strip().lower(), col)
    mapa = {}
    for canonico, nomes in SINONIMOS.items():
        for n in nomes:
            achado = disponivel.get(n) or disponivel.get(_normalizar(n))
            if achado is not None:
                mapa[canonico] = achado
                break
    return mapa


def _achatar(obj, prefixo=""):
    """JSON aninhado (winlog.event_data.Image) -> chaves planas."""
    saida = {}
    for k, v in obj.items():
        chave = f"{prefixo}{k}"
        if isinstance(v, dict):
            saida.update(_achatar(v, f"{chave}."))
        else:
            saida[chave] = v
    return saida


def _ler_ficheiro(caminho, chunk=200_000):
    """Devolve blocos (DataFrame) de qualquer um dos formatos suportados."""
    sufixo = caminho.suffix.lower()
    if sufixo == ".csv":
        for bloco in pd.read_csv(caminho, chunksize=chunk, low_memory=False,
                                 on_bad_lines="skip"):
            yield bloco
        return
    registos = []
    with open(caminho, "r", encoding="utf-8", errors="replace") as fh:
        primeiro = fh.read(1)
        fh.seek(0)
        if primeiro == "[":                      # JSON array
            dados = json.load(fh)
            registos = [_achatar(d) for d in dados if isinstance(d, dict)]
        else:                                     # JSONL / NDJSON
            for linha in fh:
                linha = linha.strip()
                if not linha:
                    continue
                try:
                    d = json.loads(linha)
                except json.JSONDecodeError:
                    continue
                if isinstance(d, dict):
                    registos.append(_achatar(d))
                if len(registos) >= chunk:
                    yield pd.DataFrame(registos)
                    registos = []
    if registos:
        yield pd.DataFrame(registos)


def _janelar(frases, labels, tempos, assinaturas, host, fonte):
    """Janelamento idêntico ao da produção, mais a assinatura agregada da janela.

    A assinatura da janela é o resumo do CONJUNTO de assinaturas de evento distintas
    que ela contém: duas janelas com a mesma assinatura são o mesmo comportamento
    repetido e basta investigar uma (fase 4).
    """
    janelas = []

    def fechar(i0, i1):
        sub_lab = labels[i0:i1]
        sigs = sorted({assinaturas[i] for i in range(i0, i1)})
        # hash curto por assinatura de evento: é o que permite, na fase 4, saber que
        # comportamentos desta janela são novidade face ao período limpo do anfitrião.
        # Guardar só o resumo da janela não chegava — janelas com 50 % de sobreposição
        # têm quase sempre conjuntos diferentes e a deduplicação não poupava nada.
        curtos = sorted(hashlib.md5(str(s).encode("utf-8")).hexdigest()[:8] for s in sigs)
        resumo = hashlib.md5("|".join(curtos).encode("utf-8")).hexdigest()[:16]
        janelas.append({
            "Content": SEP.join(frases[i0:i1]),
            "Label": 1 if any(l for l in sub_lab) else 0,
            "Computer": host,
            "ts_inicio": tempos[i0],
            "ts_fim": tempos[i1 - 1],
            "n_eventos": i1 - i0,
            "n_assinaturas": len(sigs),
            "assinatura_janela": resumo,
            "sig_eventos": " ".join(curtos),
            "fonte": fonte,
        })

    n = len(frases)
    if n < TAM_JANELA:
        if n > MIN_PARCIAL:
            fechar(0, n)
        return janelas
    ultimo = -1
    for i in range(0, n - TAM_JANELA + 1, PASSO):
        fechar(i, i + TAM_JANELA)
        ultimo = i
    resto = ultimo + TAM_JANELA
    if n - resto > MIN_PARCIAL:
        fechar(resto, n)
    return janelas


def ingerir(pasta_logs, saida, verificar_paridade=True, canal="sysmon", max_eventos=0):
    """Lê tudo o que há na pasta e devolve (DataFrame de janelas, metadados).

    `canal`: exportações reais trazem vários canais no mesmo ficheiro (Sysmon,
    Security, PowerShell). Os EventID COLIDEM entre canais — o 1 do Sysmon é criação de
    processo, o 1 do Security é outra coisa — e o pipeline deste projeto é de Sysmon.
    Misturá-los faria o modelo aprender semântica trocada. Filtra-se por omissão;
    `canal=""` desliga o filtro.
    """
    pasta = Path(pasta_logs)
    ficheiros = sorted(p for p in pasta.rglob("*") if p.suffix.lower() in EXTENSOES)
    if not ficheiros:
        raise SystemExit(f"[erro] nenhum ficheiro {sorted(EXTENSOES)} em {pasta}")

    print(f"   ficheiros encontrados: {len(ficheiros)}"
          + (f" | filtro de canal: '{canal}'" if canal else " | sem filtro de canal"))
    por_host, mapas, lidos, validos, sem_tempo, fora_canal = {}, {}, 0, 0, 0, 0

    for fich in ficheiros:
        for bloco in _ler_ficheiro(fich):
            lidos += len(bloco)
            mapa = mapear_colunas(bloco.columns)
            mapas[fich.name] = sorted(mapa)
            if "Computer" not in mapa:
                print(f"   [aviso] {fich.name}: sem coluna de anfitrião — ignorado")
                break
            if canal and "Channel" in mapa:
                antes = len(bloco)
                bloco = bloco[bloco[mapa["Channel"]].astype(str)
                              .str.contains(canal, case=False, na=False)]
                fora_canal += antes - len(bloco)
                if bloco.empty:
                    continue
            bloco = bloco.reset_index(drop=True)
            tempos = (pd.to_datetime(bloco[mapa["SystemTime"]], errors="coerce",
                                     format="mixed")
                      if "SystemTime" in mapa else pd.Series([pd.NaT] * len(bloco)))
            rotulos = (pd.to_numeric(bloco[mapa["Label"]], errors="coerce").fillna(0)
                       if "Label" in mapa else pd.Series([0] * len(bloco)))

            for pos, (_, linha) in enumerate(bloco.iterrows()):
                registo = {can: linha[col] for can, col in mapa.items() if col in linha}
                # O limite por evento é aplicado AQUI, antes do janelamento, para que a
                # verificação de paridade abaixo continue válida (opera sobre esta mesma
                # lista de frases). Ver LIMITE_EVENTO em comum.py para o porquê.
                frase = limitar_evento(serializar_evento(registo))
                if not frase:
                    continue
                ts = tempos.iloc[pos]
                if pd.isna(ts):
                    sem_tempo += 1
                    ts = pd.Timestamp("1970-01-01") + pd.Timedelta(seconds=validos)
                host = str(registo.get("Computer") or "?")
                por_host.setdefault(host, []).append(
                    (ts, frase, int(bool(rotulos.iloc[pos])), assinatura_evento(registo),
                     fich.name))
                validos += 1
            print(f"   ... {lidos} linhas lidas, {validos} eventos úteis", end="\r")
            if max_eventos and validos >= max_eventos:
                print(f"\n   [limite] {max_eventos} eventos atingido — a parar a leitura")
                break
        if max_eventos and validos >= max_eventos:
            break

    print(f"\n   eventos úteis: {validos}/{lidos} em {len(por_host)} anfitriões"
          + (f" ({fora_canal} fora do canal '{canal}')" if fora_canal else "")
          + (f"  ({sem_tempo} sem timestamp válido — ordenados por chegada)"
             if sem_tempo else ""))

    todas, paridade_ok = [], True
    for host, registos in sorted(por_host.items()):
        registos.sort(key=lambda r: r[0])
        tempos = [r[0] for r in registos]
        frases = [r[1] for r in registos]
        labels = [r[2] for r in registos]
        sigs = [r[3] for r in registos]
        fonte = registos[0][4]
        janelas = _janelar(frases, labels, tempos, sigs, host, fonte)

        # Verificação de paridade: o janelamento tem de dar exatamente o mesmo
        # Content que a função de produção. Se divergir, tudo o resto é inválido.
        if verificar_paridade:
            ref = janelas_referencia(frases, labels, tempos, host)
            if [j["Content"] for j in ref] != [j["Content"] for j in janelas]:
                paridade_ok = False
                print(f"   [ERRO] paridade falhou em {host}")
        todas.extend(janelas)
        print(f"   {host:<38} {len(registos):>8} eventos -> {len(janelas):>5} janelas")

    df = pd.DataFrame(todas)
    antes = len(df)
    df = df.drop_duplicates(subset="Content", keep="first").reset_index(drop=True)

    meta = {
        "pasta_logs": str(pasta), "ficheiros": len(ficheiros), "linhas_lidas": lidos,
        "eventos_uteis": validos, "eventos_sem_timestamp": sem_tempo,
        "anfitrioes": sorted(por_host), "janelas": len(df),
        "janelas_duplicadas_removidas": antes - len(df),
        "colunas_detetadas": mapas, "paridade_producao": paridade_ok,
        "tem_rotulos_externos": bool(df["Label"].sum()),
    }
    destino = Path(saida) / "janelas.csv"
    df.to_csv(destino, index=False)
    print(f"   janelas: {len(df)} (removidas {antes-len(df)} duplicadas) -> {destino}")
    print(f"   paridade com o janelamento de produção: "
          f"{'OK' if paridade_ok else 'FALHOU'}")
    return df, meta
