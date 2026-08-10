"""
canonicalizacao.py — remover identidade de ambiente do texto das janelas
=========================================================================

PORQUÊ (ver a ablação do atalho no CLAUDE.md e em scripts/experiencias/)
---------------------------------------------------------------------------
As medições 2, 3 e 5 são três vistas do mesmo facto: as janelas carregam
identificadores de AMBIENTE (GUIDs, SIDs, versões, nomes de pastas de produtos
instalados) e não só COMPORTAMENTO. Um classificador trivial adivinha o anfitrião
com 98,1 % de exatidão. Enquanto isso for verdade, qualquer modelo treinado sobre
estas janelas pode minimizar o erro aprendendo "que máquina é esta".

Este módulo NÃO decide nada. Produz variantes do texto e deixa a ablação
(`scripts/experiencias/ablacao_canonicalizacao.py`) medir se o atalho desapareceu.

OS TRÊS NÍVEIS E O CRITÉRIO DE CADA UM
--------------------------------------
  N0 — cru. O texto tal como o pipeline o produz. É o controlo.

  N1 — identificadores voláteis. Substitui o que é irrepetível entre máquinas mas
       não é comportamento: GUIDs, SIDs, IPs, versões de produto, blocos hexadecimais,
       inteiros longos, hashes de publicador de pacotes, nomes de ficheiros temporários
       aleatórios e o nome da própria máquina.
       PORQUÊ ESTES: nenhum deles pode ter significado aprendido num anfitrião novo —
       o GUID `{0c206a16-...}` do CompatTelRunner desta máquina nunca aparecerá noutra.
       PORQUÊ NÃO MAIS: nomes de executáveis, EventID, IntegrityLevel e a estrutura
       do caminho ficam intactos, porque É neles que o comportamento vive
       (`mstsc.exe`, `CreateRemoteThread`, execução a partir de `\\AppData\\Local\\Temp`).

  N2 — N1 + colapso do interior dos caminhos. `C:\\Program Files\\SplunkUniversalForwarder\\
       bin\\splunk-winevtlog.exe` passa a `C:\\Program Files\\...\\splunk-winevtlog.exe`.
       PORQUÊ: as pastas intermédias são inventário de software instalado — é aí que
       vivem `splunkuniversalforwarder`, `edgeupdate`, `windowsapps`, os termos que a
       análise de importâncias mostrou serem os mais preditivos do anfitrião.
       CUSTO ASSUMIDO: o N2 também destrói sinal comportamental legítimo (perde-se
       "executou a partir de Temp"). É por isso um teste de ablação, não uma proposta
       de produção: mede quanto do sinal depende da árvore de diretórios.

O QUE ESTE MÓDULO NÃO CONSEGUE FAZER (e é preciso dizê-lo na tese)
------------------------------------------------------------------
O nome final do ficheiro é ao mesmo tempo inventário e comportamento:
`splunk-winevtlog.exe` identifica o ambiente, `mimikatz.exe` identifica o ataque.
Remover um remove o outro. Nenhum nível aqui os separa, e a ablação vai quantificar
exatamente esse limite — que é um resultado, não uma falha do método.

Uso:
    python scripts/canonicalizacao.py          # mostra exemplos antes/depois
    from canonicalizacao import canonicalizar  # canonicalizar(texto, nivel=1, host=...)
"""

import re
import sys
from pathlib import Path

SEP = ";-;"

# --- N1: identificadores voláteis -------------------------------------------
# A ordem importa: o IP tem de ser testado antes da versão (ambos são grupos de
# números separados por pontos) e o hexadecimal antes do inteiro longo.
_REGRAS_N1 = [
    # GUID entre chavetas e GUID nu
    (re.compile(r"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}"), "{<GUID>}"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<GUID>"),
    # SID de domínio/utilizador
    (re.compile(r"\bS-1-[0-9]+(?:-[0-9]+)+"), "<SID>"),
    # IPv4 (antes da versão!)
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    # versões de produto: 10.0.19041.2180, 108.0.1462.46, v4.0.30319
    (re.compile(r"\b\d+\.\d+\.\d+(?:\.\d+)*\b"), "<VER>"),
    # hash de publicador de pacote da Store: ..._x64__8wekyb3d8bbwe
    (re.compile(r"(?<=_)[a-z0-9]{13}\b"), "<PUBID>"),
    # blocos hexadecimais com pelo menos um dígito (>=8 caracteres)
    (re.compile(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,}\b"), "<HEX>"),
    # ficheiros temporários com componente aleatória: is-6796P.tmp, EDGEMITMP_0AA5B.tmp
    (re.compile(r"\b[\w\-]*\d[\w\-]*\.tmp\b", re.IGNORECASE), "<TMP>.tmp"),
    # diretórios temporários do NGEN: \Temp\b00-0\
    (re.compile(r"(?<=\\Temp\\)[0-9a-f]{2,4}-\d+(?=\\)", re.IGNORECASE), "<TMP>"),
    # inteiros longos soltos (PIDs, contadores, tamanhos). Os EventID são <=26 e ficam.
    (re.compile(r"\b\d{4,}\b"), "<NUM>"),
]

# --- N2: colapso do interior dos caminhos -----------------------------------
# Um "caminho" começa em C:\, \\?\C:\, \\servidor\, \REGISTRY\ ou HKLM\.
_CAMINHO = re.compile(
    r"(?:\\\\\?\\)?(?:[A-Za-z]:\\|\\\\[\w<>\-]+\\|\\REGISTRY\\|HK[A-Z]{2}\\)"
    r"[^|\n]*?(?=(?: \| )|$)"
)
_PREFIXO_MANTIDO = 2   # nº de componentes iniciais preservados


def _colapsar_caminho(m):
    bruto = m.group(0).rstrip()
    partes = [p for p in bruto.split("\\") if p != ""]
    if len(partes) <= _PREFIXO_MANTIDO + 1:
        return m.group(0)
    cabeca = partes[:_PREFIXO_MANTIDO]
    cauda = partes[-1]
    prefixo = "\\\\?\\" if bruto.startswith("\\\\?\\") else ("\\" if bruto.startswith("\\") else "")
    return prefixo + "\\".join(cabeca + ["..."] + [cauda])


def canonicalizar(texto, nivel=1, host=None):
    """Devolve o texto com a identidade de ambiente removida ao nível pedido.

    nivel=0 devolve o original (controlo). host, se dado, é o valor da coluna
    Computer: o nome curto da máquina é substituído por <HOST> antes de tudo o
    resto, porque aparece embebido em caminhos UNC e em nomes de serviços.
    """
    if nivel <= 0:
        return texto
    t = str(texto)
    if host:
        curto = str(host).split(".")[0]
        if len(curto) >= 4:
            t = re.sub(re.escape(curto), "<HOST>", t, flags=re.IGNORECASE)
    for rx, sub in _REGRAS_N1:
        t = rx.sub(sub, t)
    if nivel >= 2:
        t = _CAMINHO.sub(_colapsar_caminho, t)
    return t


def canonicalizar_serie(conteudos, computadores, nivel=1):
    """Aplica `canonicalizar` a duas colunas alinhadas (Content, Computer)."""
    return [canonicalizar(c, nivel, h) for c, h in zip(conteudos, computadores)]


def _demonstracao():
    """Exemplos reais antes/depois — para o texto da dissertação."""
    import pandas as pd

    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raiz = Path(__file__).resolve().parent.parent
    te = pd.read_csv(raiz / "app" / "windows_dataset" / "test_lmd_split.csv",
                     usecols=["Content", "Computer"], nrows=400)

    vistos, exemplos = set(), []
    for conteudo, host in zip(te["Content"].astype(str), te["Computer"]):
        for ev in conteudo.split(SEP):
            ev = ev.strip()
            chave = re.sub(r"[^A-Za-z|]", "", ev)[:60]
            if not ev or chave in vistos:
                continue
            n1 = canonicalizar(ev, 1, host)
            if n1 != ev:
                vistos.add(chave)
                exemplos.append((ev, n1, canonicalizar(ev, 2, host)))
            if len(exemplos) >= 8:
                break
        if len(exemplos) >= 8:
            break

    print("=" * 78)
    print(" CANONICALIZAÇÃO — exemplos reais de janelas do LMD")
    print("=" * 78)
    for cru, n1, n2 in exemplos:
        print("\n  N0 (cru) :", cru[:190])
        print("  N1 (ids) :", n1[:190])
        if n2 != n1:
            print("  N2 (+dir):", n2[:190])
    print("\n" + "=" * 78)
    print(" Nota: N1 mantém o nome do executável e o EventID; N2 esvazia as pastas")
    print(" intermédias, que é onde vive o inventário de software instalado.")
    print("=" * 78)


if __name__ == "__main__":
    _demonstracao()
