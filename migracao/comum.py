"""
comum.py — utilidades partilhadas do protótipo de migração
===========================================================

Regra de ouro deste protótipo: **nada do pipeline de serviço é alterado ou duplicado**.
As funções que definem o formato dos dados (serialização de um evento, janelamento,
assinatura semântica) são IMPORTADAS dos ficheiros de produção, não copiadas — se elas
mudarem, a migração acompanha automaticamente.

Os módulos são carregados por caminho (`importlib`) e não por `import app.services.X`
de propósito: `app/__init__.py` carrega pesos de modelos e ligações à BD, o que tornaria
um protótipo de CPU dependente da GPU e do ambiente completo. Carregar o ficheiro solto
funciona porque tanto o `soc_investigator.py` como o `gerar_janelas_lmd.py` só importam
`json`/`os`/`re`/`pandas` ao nível do módulo.
"""

import gzip
import importlib.util
import json
import os
import sys
from pathlib import Path

import numpy as np

RAIZ = Path(__file__).resolve().parent.parent
SEP = ";-;"

# ---------------------------------------------------------------------------
# A migração lê a JANELA INTEIRA (2026-08-05) — porquê, e porquê só aqui
# ---------------------------------------------------------------------------
# O carregador do LogLLM procurava ' ;-; ' (com espaços) num corpus que usa
# ';-;', pelo que a janela chegava ao modelo como uma linha só e o collator a
# truncava em 100 tokens: 4 dos 128 eventos lidos no OpTC. Como o indicador de
# compromisso está, em mediana, no evento 46, quase nunca era lido — e era essa,
# e não a agregação da janela, a causa da sensibilidade baixa.
#
# Medido no cenário de migração (80/20 por blocos, mesmo corpus, mesma base,
# mudando só isto): sensibilidade 61,4 -> 93,0 %, F1 73,7 -> 94,6 %, e o detetor
# passa a bater o piso trivial em 5 anfitriões em vez de 3.
#
# PORQUÊ só aqui e não globalmente: o `customDataset.py` é partilhado com o que
# produziu os números publicados da tese. Ligar o regime novo à entrada do
# pacote `migracao` dá-lhe o comportamento correto sem tornar irreprodutível o
# que está escrito. Para reproduzir o regime antigo numa migração:
# `set LOGLLM_JANELA_COMPLETA=0`.
os.environ.setdefault("LOGLLM_JANELA_COMPLETA", "1")

# Custo desta escolha, medido: o BERT passa a processar 128 sequências por
# janela em vez de 1. A micro-lote 4 a memória gráfica esgota-se e o gestor do
# Windows derrama para RAM partilhada — 200x mais lento, sem UM erro no registo.
# A micro-lote 1 cabe em ~17 GB. O treino passa de 8,7 para 87 min.
MICRO_LOTE_MIGRACAO = int(os.getenv("MIGRACAO_MICRO_LOTE", "1"))

# ---------------------------------------------------------------------------
# Limite de texto por evento (2026-08-01) — porquê, e porquê este valor
# ---------------------------------------------------------------------------
# Medido no OpTC: as janelas de ataque tinham 8 a 16x mais caracteres por evento
# que as benignas (70 contra 585-1115), porque o adaptador copiava inteiro o texto
# do ScriptBlock logging do PowerShell. O efeito é que o simples NÚMERO DE
# CARACTERES da janela separava ataque de benigno com AUC 0,975 — melhor do que
# qualquer modelo treinado. Um detetor avaliado nessas condições não está a ser
# avaliado: está a competir com uma régua.
#
# 150 sai de uma REGRA, não de um julgamento: o menor limite que preserve >=95 % do
# texto benigno, medido só em janelas benignas — critério implantável, porque é o que
# uma migração tem antes de existir qualquer rótulo. Validado fora da amostra: duas
# divisões independentes dos anfitriões escolhem 150, e nos que não participaram na
# escolha a retenção do benigno fica em 93-97 % enquanto o texto dos ataques cai de
# 585-1115 para 78-112 caracteres por evento (gzip 0,89 -> 0,57-0,62).
#
# Aplica-se à MIGRAÇÃO apenas. O `gerar_janelas_lmd.py` não é tocado, para que os
# resultados do LMD publicados na dissertação continuem reproduzíveis.
# `MIGRACAO_MAX_CHARS_EVENTO=0` desliga o limite.
LIMITE_EVENTO = int(os.getenv("MIGRACAO_MAX_CHARS_EVENTO", "150"))


def limitar_evento(texto):
    """Trunca o texto de UM evento serializado ao limite configurado."""
    if not texto or LIMITE_EVENTO <= 0:
        return texto
    return texto[:LIMITE_EVENTO]


def limitar_janela(content):
    """Aplica o limite a cada evento de um Content já montado (SEP-separado)."""
    if not content or LIMITE_EVENTO <= 0:
        return content
    return SEP.join(e[:LIMITE_EVENTO] for e in str(content).split(SEP))


def _carregar(nome, caminho_relativo):
    caminho = RAIZ / caminho_relativo
    spec = importlib.util.spec_from_file_location(nome, caminho)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


# Módulos de produção reutilizados (ver docstring)
_SOC = _carregar("_soc_investigator", "app/services/soc_investigator.py")
_GJL = _carregar("_gerar_janelas", "scripts/modelo/gerar_janelas_lmd.py")

assinatura_evento = _SOC._assinatura_semantica          # assinatura comportamental
serializar_evento = _GJL.extrair_semantica_lmd_para_modelo   # dict -> "EventID N | Image X"
janelas_referencia = _GJL.janelas_de_um_host            # usado só na verificação de paridade
from canonicalizacao import canonicalizar  # noqa: E402  (módulo local)
TAM_JANELA = _GJL.MAX_SEQ_LEN                            # 128
PASSO = _GJL.STRIDE                                      # 64
MIN_PARCIAL = _GJL.MIN_JANELA_PARCIAL                    # 32


def consola_utf8():
    """A consola do Windows é cp1252; sem isto, qualquer acento rebenta o script."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def barra(titulo, largura=86):
    print("\n" + "=" * largura + f"\n {titulo}\n" + "=" * largura, flush=True)


def escrever_json(caminho, dados):
    Path(caminho).parent.mkdir(parents=True, exist_ok=True)
    Path(caminho).write_text(json.dumps(dados, indent=2, ensure_ascii=False,
                                        default=str), encoding="utf-8")


def ler_json(caminho):
    return json.loads(Path(caminho).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Estatísticas triviais — o piso que qualquer detetor tem de bater
# (medido em 2026-07-28: a razão de compressão sozinha dá AUC 0,761–0,950)
# ---------------------------------------------------------------------------
def estatisticas_janela(conteudo):
    texto = str(conteudo)
    eventos = [e for e in texto.split(SEP) if e.strip()]
    bits = 8.0 * len(gzip.compress(texto.encode("utf-8"), 9))
    n_ch = max(len(texto), 1)
    return {
        "razao_gzip": bits / n_ch,
        "frac_distintos": len(set(eventos)) / max(len(eventos), 1),
        "n_chars": float(n_ch),
    }


def matriz_estatisticas(conteudos):
    return np.array([[v for v in estatisticas_janela(c).values()] for c in conteudos])


NOMES_ESTATISTICAS = list(estatisticas_janela("x").keys())


# ---------------------------------------------------------------------------
# O piso é o MÁXIMO sobre as estatísticas triviais (2026-08-01)
# ---------------------------------------------------------------------------
# Até aqui o piso era a razão de compressão sozinha. Medido no OpTC: o gzip dava
# 0,9069 e o simples NÚMERO DE CARACTERES dava 0,9893 — o controlo estava a ser
# escolhido à partida, e era o mais fraco dos disponíveis. Um piso subestimado
# aprova modelos que não deviam passar.
#
# Usa-se a AUC EFETIVA max(auc, 1-auc): um controlo mede a informação disponível
# numa estatística, não a convenção de sinal com que se decidiu exprimi-la.
def piso_trivial(y, conteudos=None, matriz=None):
    """Devolve (piso, nome_da_estatistica_vencedora). Piso = melhor AUC efetiva."""
    M = matriz if matriz is not None else matriz_estatisticas(
        [str(c) for c in conteudos])
    melhor, qual = 0.0, None
    for j, nome in enumerate(NOMES_ESTATISTICAS):
        a = auc(y, M[:, j])
        if np.isnan(a):
            continue
        ef = max(a, 1.0 - a)
        if ef > melhor:
            melhor, qual = ef, nome
    return melhor, qual


# ---------------------------------------------------------------------------
# Avaliação emparelhada por comprimento (2026-08-01)
# ---------------------------------------------------------------------------
# Sem isto não se distingue deteção de contagem de caracteres. Constrói-se um
# subconjunto em que as duas classes têm a mesma distribuição de comprimento; o que
# sobrar de separação já não pode ser comprimento, porque o comprimento foi igualado.
# Medido: o controlo trivial cai para 0,52-0,57 nesse subconjunto, e um modelo com
# sinal próprio mantém-se em ~0,83.
def indices_emparelhados(y, n_chars, calibre=0.10, k=3, semente=31, minimo=8):
    """Índices de um subconjunto com o comprimento igualado entre classes.

    calibre: distância máxima em log(n_chars); 0,10 ≈ ±11 % de comprimento.
    Devolve None se não houver pares suficientes (a tarefa é trivialmente separável
    por comprimento, e isso é ele próprio o resultado)."""
    y = np.asarray(y, int)
    ln = np.log(np.clip(np.asarray(n_chars, float), 1, None))
    rng = np.random.default_rng(semente)
    ia = np.where(y == 1)[0]
    ib_all = np.where(y == 0)[0]
    if len(ia) == 0 or len(ib_all) == 0:
        return None
    usados, sel_a, sel_b = set(), [], []
    for i in rng.permutation(ia):
        cand = [j for j in ib_all[np.abs(ln[ib_all] - ln[i]) <= calibre]
                if j not in usados]
        if not cand:
            continue
        esc = rng.choice(cand, size=min(k, len(cand)), replace=False)
        usados.update(int(j) for j in esc)
        sel_a.append(int(i))
        sel_b.extend(int(j) for j in esc)
    if len(sel_a) < minimo or len(sel_b) < minimo:
        return None
    return np.array(sel_a + sel_b)


def auc(y, s):
    """Probabilidade de uma janela de ataque pontuar acima de uma benigna."""
    y, s = np.asarray(y, int), np.asarray(s, float)
    pos, neg = int((y == 1).sum()), int((y == 0).sum())
    if pos < 1 or neg < 1:
        return float("nan")
    ordem = np.argsort(s, kind="mergesort")
    r = np.empty(len(s), float)
    r[ordem] = np.arange(1, len(s) + 1)
    vals, inv, cont = np.unique(s, return_inverse=True, return_counts=True)
    soma = np.zeros(len(vals))
    np.add.at(soma, inv, r)
    r = (soma / cont)[inv]
    return float((r[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg))


def pastas_saida(base):
    """Estrutura de saída, criada à cabeça para o resto do código não se preocupar."""
    base = Path(base)
    caminhos = {
        "base": base,
        "janelas": base / "janelas",
        "perfis": base / "perfis",
        "detetores": base / "detetores",
        "fila": base / "fila",
        "relatorios": base / "relatorios",
    }
    for c in caminhos.values():
        c.mkdir(parents=True, exist_ok=True)
    return caminhos
