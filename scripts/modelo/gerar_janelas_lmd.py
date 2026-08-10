"""
gerar_janelas_lmd.py
====================
Gerador de janelas de treino/teste para o LogLLM a partir do LMD-2023,
corrigindo os problemas metodológicos do gerador anterior (windows_teste.py):

P1. LABELS — LMD-2023 (Smiliotopoulos et al., IJIS 2023) tem 3 classes:
      0 = Normal | 1 = EoRS (Exploitation of Remote Services)
      2 = EoHT (Exploitation of Hashing Techniques, ex.: Mimikatz/LSASS)
    As classes 1 e 2 são AMBAS lateral movement. O gerador antigo propagava
    max(labels), criando janelas com Label=2 que o BalancedSampler ignorava
    silenciosamente (ataques excluídos do treino). Aqui: janela = 1 se
    existir QUALQUER log com label 1 ou 2 (deteção binária), preservando
    contagens por família (n_eors / n_eoht) como metadados para análise.

P2. JANELAS POR MÁQUINA — o gerador antigo percorria o CSV pela ordem do
    ficheiro (48% dos pares consecutivos retrocedem no tempo; troca de
    máquina a cada ~44 linhas), pelo que quase todas as janelas misturavam
    2-3 hosts em ordem não-causal. Aqui: agrupa-se por Computer e
    ordena-se por SystemTime (o único timestamp completo do dataset) ANTES
    do janelamento — cada janela é uma história causal de UM host. A
    correlação inter-host é responsabilidade do 2.º estágio (RCA), não do
    classificador.

P3. SPLIT TEMPORAL SEM FUGA — o split antigo era aleatório sobre janelas
    sobrepostas (stride 50%) e 70% duplicadas → janelas iguais/meio
    sobrepostas caíam em treino E teste, inflacionando as métricas.
    Aqui: corte temporal por host no quantil TRAIN_FRACTION dos logs;
    janelas que atravessam a fronteira são descartadas; deduplicação de
    Content dentro de cada partição e remoção do teste de qualquer Content
    presente no treino (anti-leak).

P4. PARIDADE TREINO-INFERÊNCIA — a extração semântica (campos e máscaras
    <USER>/<IP>) é uma cópia exata de
    app/services/anomaly_service.py::extrair_semantica_lmd_para_modelo,
    para que o modelo veja em produção exatamente o que viu em treino.

NOTA sobre a "aleatoriedade da rede": a robustez NÃO se obtém misturando
fontes dentro da janela (isso destrói o sinal sequencial), mas sim:
  (a) baralhando a ordem de apresentação das janelas no treino (sampler);
  (b) aplicando a augmentation drop/swap do train.py SÓ ao conjunto de
      treino (simula perda e latência do collector dentro de um host).

Saídas (na pasta LMD/):
  LMD_JANELAS_HOST_TRAIN.csv  — colunas: Content,Label,Computer,n_eors,n_eoht,ts_inicio,ts_fim
  LMD_JANELAS_HOST_TEST.csv   — idem
(As colunas extra são ignoradas pelo CustomDataset, que só lê Content/Label.)
"""

import re
from pathlib import Path

import pandas as pd

# =========================================================================
# CONFIGURAÇÃO
# =========================================================================
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent  # scripts/<grupo>/ -> raiz do projeto
ARQUIVO_LMD = PROJECT_ROOT / "LMD" / "LMD-2023 [2.3M Elements][Labelled]checked.csv"

OUT_TRAIN = PROJECT_ROOT / "LMD" / "LMD_JANELAS_HOST_TRAIN.csv"
OUT_TEST = PROJECT_ROOT / "LMD" / "LMD_JANELAS_HOST_TEST.csv"

MAX_SEQ_LEN = 128          # tamanho da janela (nº de logs) — igual à inferência
STRIDE = 64                # sobreposição de 50% APENAS dentro de cada partição
TRAIN_FRACTION = 0.8       # fração temporal inicial de cada host para treino
MIN_JANELA_PARCIAL = MAX_SEQ_LEN // 4  # aceitar janela final parcial se > isto
DELIMITER = ";-;"
CHUNKSIZE = 200_000

# Labels de ataque do LMD-2023 (ver P1)
LABELS_ATAQUE = {1, 2}

COLUNAS = [
    "Computer", "SystemTime", "Label",
    "EventID", "Image", "CommandLine", "TargetObject", "TargetFilename",
]


# =========================================================================
# EXTRAÇÃO SEMÂNTICA — cópia exata da produção (anomaly_service.py), P4
# =========================================================================

def mascarar_dados_sensiveis(texto):
    if not isinstance(texto, str):
        return texto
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
        try:
            evento = str(int(float(evento)))
        except Exception:
            pass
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


# =========================================================================
# JANELAMENTO POR HOST (P2)
# =========================================================================

def janelas_de_um_host(frases, labels, tempos, computer):
    """Sliding window sobre a sequência CRONOLÓGICA de um único host.

    Returns: lista de dicts prontos para DataFrame.
    """
    janelas = []

    def _fechar(i0, i1):
        sub_lab = labels[i0:i1]
        n_eors = sum(1 for l in sub_lab if l == 1)
        n_eoht = sum(1 for l in sub_lab if l == 2)
        janelas.append({
            "Content": DELIMITER.join(frases[i0:i1]),
            "Label": 1 if (n_eors or n_eoht) else 0,
            "Computer": computer,
            "n_eors": n_eors,
            "n_eoht": n_eoht,
            "ts_inicio": tempos[i0],
            "ts_fim": tempos[i1 - 1],
        })

    n = len(frases)
    if n < MAX_SEQ_LEN:
        if n > MIN_JANELA_PARCIAL:
            _fechar(0, n)
        return janelas

    ultimo_inicio = -1
    for i in range(0, n - MAX_SEQ_LEN + 1, STRIDE):
        _fechar(i, i + MAX_SEQ_LEN)
        ultimo_inicio = i

    # cauda: logs após a última janela completa
    resto_inicio = ultimo_inicio + MAX_SEQ_LEN
    if n - resto_inicio > MIN_JANELA_PARCIAL:
        _fechar(resto_inicio, n)

    return janelas


def gerar():
    print(f"[*] A ler {ARQUIVO_LMD.name} em chunks de {CHUNKSIZE}...")

    # Acumuladores por host: listas de (timestamp, frase, label)
    por_host: dict[str, list] = {}
    total_lidos = 0
    total_validos = 0

    for chunk in pd.read_csv(ARQUIVO_LMD, usecols=COLUNAS, chunksize=CHUNKSIZE, low_memory=False):
        total_lidos += len(chunk)
        labels = pd.to_numeric(chunk["Label"], errors="coerce").fillna(0).astype(int)
        tempos = pd.to_datetime(chunk["SystemTime"], errors="coerce")

        for row, lbl, ts in zip(chunk.to_dict("records"), labels, tempos):
            if pd.isna(ts):
                continue
            frase = extrair_semantica_lmd_para_modelo(row)
            if not frase:
                continue
            host = str(row.get("Computer") or "?")
            por_host.setdefault(host, []).append((ts, frase, int(lbl)))
            total_validos += 1

        print(f"    ... {total_lidos} linhas processadas", end="\r")

    print(f"\n[*] Logs válidos: {total_validos}/{total_lidos} em {len(por_host)} hosts.")

    janelas_train: list = []
    janelas_test: list = []

    for host, registos in sorted(por_host.items()):
        # P2: ordenação CRONOLÓGICA dentro do host
        registos.sort(key=lambda r: r[0])
        tempos = [r[0] for r in registos]
        frases = [r[1] for r in registos]
        labels = [r[2] for r in registos]

        # P3: fronteira temporal no quantil TRAIN_FRACTION dos logs do host
        corte = int(len(registos) * TRAIN_FRACTION)
        ts_corte = tempos[corte - 1] if corte > 0 else None

        jt = janelas_de_um_host(frases[:corte], labels[:corte], tempos[:corte], host)
        jv = janelas_de_um_host(frases[corte:], labels[corte:], tempos[corte:], host)
        janelas_train.extend(jt)
        janelas_test.extend(jv)

        n_atk = sum(1 for l in labels if l in LABELS_ATAQUE)
        print(
            f"    {host:42s} logs={len(registos):8d} (ataque: {n_atk:7d}) "
            f"| corte={ts_corte} | janelas treino={len(jt):5d} teste={len(jv):5d}"
        )

    df_train = pd.DataFrame(janelas_train)
    df_test = pd.DataFrame(janelas_test)

    # P3: deduplicação + anti-leak
    antes_tr, antes_te = len(df_train), len(df_test)
    df_train = df_train.drop_duplicates(subset="Content", keep="first")
    df_test = df_test.drop_duplicates(subset="Content", keep="first")
    df_test = df_test[~df_test["Content"].isin(set(df_train["Content"]))]

    print(f"\n[*] Dedup treino: {antes_tr} → {len(df_train)} | Dedup+anti-leak teste: {antes_te} → {len(df_test)}")

    # Baralhar a ordem de apresentação das janelas de treino (inter-janela,
    # nunca intra-janela) — ver NOTA no cabeçalho.
    df_train = df_train.sample(frac=1, random_state=42).reset_index(drop=True)

    df_train.to_csv(OUT_TRAIN, index=False)
    df_test.to_csv(OUT_TEST, index=False)

    for nome, df in [("TREINO", df_train), ("TESTE", df_test)]:
        vc = df["Label"].value_counts().to_dict()
        print(
            f"[✓] {nome}: {len(df)} janelas | Normais(0): {vc.get(0, 0)} | "
            f"Ataque(1): {vc.get(1, 0)} | EoRS-only: {int(((df['n_eors'] > 0) & (df['n_eoht'] == 0)).sum())} | "
            f"EoHT-only: {int(((df['n_eoht'] > 0) & (df['n_eors'] == 0)).sum())}"
        )
    print(f"\n[✓] Guardado em:\n    {OUT_TRAIN}\n    {OUT_TEST}")


if __name__ == "__main__":
    gerar()
