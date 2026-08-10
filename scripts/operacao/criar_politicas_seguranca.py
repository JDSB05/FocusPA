# -*- coding: utf-8 -*-
"""
Cria políticas de segurança em linguagem natural (PT-PT) e ingere-as no
ChromaDB (coleção 'policies') e na BD Postgres — o mesmo caminho do
policy_controller.add_policy da web (chunks + embeddings MiniLM + metadados).

Depois testa a identificação de quebra de políticas: para cada cenário de
ataque típico do LMD, pesquisa a coleção como o chroma_policy_search_tool
faz e mostra a política devolvida.

Uso:  python scripts/operacao/criar_politicas_seguranca.py [--apagar]
"""
import sys
sys.stdout.reconfigure(encoding="utf-8")

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

POLITICAS = {
    "Acesso Remoto e Movimento Lateral": """
Política de Acesso Remoto e Prevenção de Movimento Lateral.
O acesso remoto entre máquinas internas está restrito ao pessoal de administração
de sistemas e apenas a partir de servidores de gestão autorizados. É proibido
iniciar sessões RDP (mstsc.exe ou qualquer outro cliente de Remote Desktop, porta
3389) de uma estação de trabalho normal para outra estação de trabalho ou servidor
interno. A utilização de ferramentas de administração remota como PsExec, wmic,
winrm ou partilhas administrativas (C$, ADMIN$) fora de janelas de manutenção
planeadas e documentadas constitui violação desta política. Qualquer ligação
remota entre postos de trabalho deve ser tratada como suspeita de movimento
lateral (Exploitation of Remote Services) e investigada de imediato.
""",
    "Proteção de Credenciais": """
Política de Proteção de Credenciais e Memória de Processos Sensíveis.
É estritamente proibido qualquer acesso de leitura à memória do processo
lsass.exe por processos que não pertençam ao sistema operativo ou a software de
segurança autorizado. Acessos com máscaras de permissão de leitura de memória
(por exemplo GrantedAccess 0x1010 ou 0x1fffff) a partir de ferramentas não
autorizadas indicam despejo de credenciais (credential dumping, por exemplo
mimikatz) e constituem incidente de segurança crítico. A extração, cópia ou
transmissão de hashes de palavras-passe, tickets Kerberos ou segredos LSA é
proibida em qualquer circunstância. Contas cujas credenciais tenham sido
potencialmente expostas devem ser bloqueadas e as palavras-passe rodadas de
imediato.
""",
    "Integridade de Processos e Injeção de Código": """
Política de Integridade de Processos.
É proibida a injeção de código em processos em execução (CreateRemoteThread,
process hollowing, process tampering) por qualquer software que não faça parte
da lista de aplicações de segurança autorizadas. A criação de threads remotas
noutro processo (Sysmon EventID 8), especialmente em processos de sistema como
svchost.exe, lsass.exe ou spoolsv.exe, é sempre tratada como ataque em curso.
Processos cujo pai não corresponda à cadeia legítima do sistema operativo (por
exemplo, uma consola de gestão mmc.exe lançada por explorer.exe com eventvwr.msc
para contornar o UAC) violam esta política. Binários executados a partir de
pastas temporárias ou de perfis de utilizador com ligações de rede de saída
devem ser bloqueados e investigados.
""",
    "Integridade dos Registos de Auditoria": """
Política de Integridade e Retenção dos Registos de Auditoria (logs).
Os registos de eventos do Windows e a telemetria de segurança (Sysmon, canais
WINEVT) são um ativo crítico de auditoria. É proibido limpar, desativar,
desinstalar manifestos (wevtutil uninstall-manifest) ou alterar a configuração
dos canais de log e do Sysmon (incluindo alterações à configuração do Sysmon,
EventID 16) fora de operações de atualização documentadas e aprovadas. Qualquer
tentativa de cegar, apagar ou adulterar o logging é considerada Defense Evasion
e tratada como incidente de severidade alta, pois normalmente antecede ou
acompanha outra atividade maliciosa. Os logs devem ser retidos de forma
centralizada por um período mínimo de 12 meses.
""",
    "Comunicações de Rede e Exfiltração": """
Política de Comunicações de Rede Autorizadas.
As ligações de rede de saída estão limitadas aos serviços de negócio aprovados.
São proibidas ligações de processos do utilizador para portas associadas a
ferramentas de ataque (por exemplo, porta 4444 e portas de reverse shell
conhecidas), bem como resoluções DNS efetuadas por processos que normalmente
não comunicam com a rede (rundll32.exe, mmc.exe, motores de scripts). Túneis,
proxies não autorizados e canais de comando e controlo (C2) sobre named pipes
ou DNS constituem violação grave. Transferências de dados para destinos externos
não classificados devem ser bloqueadas e reportadas como possível exfiltração.
""",
    "Software Autorizado e Contas Privilegiadas": """
Política de Software Autorizado e Utilização de Contas Privilegiadas.
Apenas software aprovado pela equipa de TI pode ser instalado e executado nos
sistemas da organização. A execução de ferramentas de dual-use (PsTools,
utilitários de despejo de memória, scanners de rede) por utilizadores não
autorizados é proibida. As contas privilegiadas (administradores de domínio e
locais) só podem ser utilizadas para tarefas de administração explícitas, nunca
para navegação, email ou sessões interativas em estações de trabalho comuns.
A elevação de privilégios fora dos mecanismos aprovados (incluindo o contorno
do UAC) constitui violação desta política e deve gerar alerta imediato.
""",
}

# Cenários de teste: descrição de ataque típica do LMD → política esperada
CENARIOS_TESTE = [
    ("Sessão RDP mstsc.exe de uma workstation para outro host interno na porta 3389",
     "Acesso Remoto e Movimento Lateral"),
    ("Processo desconhecido acedeu à memória do lsass.exe com GrantedAccess 0x1010 (mimikatz)",
     "Proteção de Credenciais"),
    ("EventID 8 CreateRemoteThread de <unknown process> para svchost.exe — injeção de código",
     "Integridade de Processos e Injeção de Código"),
    ("wevtutil.exe a desinstalar manifestos de canais de log do Windows Defender",
     "Integridade dos Registos de Auditoria"),
    ("Executável em pasta temporária com ligação de saída para IP externo na porta 4444",
     "Comunicações de Rede e Exfiltração"),
    ("explorer.exe lançou mmc.exe com eventvwr.msc para contornar o UAC",
     "Software Autorizado e Contas Privilegiadas"),  # aceitável também: Integridade de Processos
]


def main(apagar: bool = False):
    from app.services.chroma_client import get_chroma_client
    from app.services.embeddings import embed
    from app.utils.text_chunker import split_into_word_chunks, get_embedding_chunks

    chroma = get_chroma_client()
    if chroma is None:
        print("[ERRO] ChromaDB indisponível.")
        return 1
    col = chroma.get_or_create_collection("policies")

    if apagar:
        for nome in POLITICAS:
            try:
                col.delete(where={"name": nome})
                print(f"[--apagar] chunks de '{nome}' removidos do Chroma")
            except Exception as e:
                print(f"[--apagar][WARN] {nome}: {e}")

    # ------------------------------------------------------------------ Chroma
    existentes = set()
    try:
        got = col.get(include=["metadatas"])
        existentes = {(m or {}).get("name") for m in (got.get("metadatas") or [])}
    except Exception:
        pass

    for nome, texto in POLITICAS.items():
        texto = " ".join(texto.split())
        if nome in existentes:
            print(f"[SKIP] '{nome}' já existe no Chroma")
            continue
        chunks = split_into_word_chunks(texto, chunk_words=800, overlap=80) or [texto]
        total = len(chunks)
        embeddings = embed(get_embedding_chunks(nome, "politicas_seguranca_nl.md", chunks, []))
        ids = [f"{nome}::chunk-{i:04d}" for i in range(total)]
        metadatas = [{
            "name": nome,
            "filename": "politicas_seguranca_nl.md",
            "chunk_index": i,
            "total_chunks": total,
            "es_query": "",
            "reasoning": "",
        } for i in range(total)]
        col.add(ids=ids, documents=chunks, metadatas=metadatas, embeddings=embeddings)
        print(f"[OK] '{nome}' → {total} chunk(s) no Chroma")

    # ------------------------------------------------------------------ BD
    try:
        from app import create_app
        flask_app = create_app()
        with flask_app.app_context():
            from app.model import Policy, db
            for nome, texto in POLITICAS.items():
                if Policy.query.filter_by(name=nome).first():
                    print(f"[SKIP] '{nome}' já existe na BD")
                    continue
                db.session.add(Policy(name=nome, content=" ".join(texto.split())))
                print(f"[OK] '{nome}' inserida na BD")
            db.session.commit()
    except Exception as e:
        print(f"[WARN] BD não atualizada (Chroma é o que o RCA usa): {e}")

    # ------------------------------------------------------------------ Teste
    print("\n" + "=" * 70)
    print(" TESTE DE IDENTIFICAÇÃO DE QUEBRA DE POLÍTICAS (retrieval Chroma)")
    print("=" * 70)
    acertos = 0
    for query, esperado in CENARIOS_TESTE:
        vec = embed([query])[0]
        res = col.query(query_embeddings=[vec], n_results=2)
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        nomes = [(m or {}).get("name") for m in metas]
        top = nomes[0] if nomes else None
        ok = esperado in nomes
        acertos += int(ok)
        marca = "✔" if ok else "✘"
        print(f"\n{marca} Cenário: {query}")
        print(f"   Top-2: {[(n, round(d, 3)) for n, d in zip(nomes, dists)]}")
        print(f"   Esperado: '{esperado}' | Top-1: '{top}'")
    print(f"\nResultado: política esperada no top-2 em {acertos}/{len(CENARIOS_TESTE)} cenários")
    return 0


if __name__ == "__main__":
    sys.exit(main(apagar="--apagar" in sys.argv))
