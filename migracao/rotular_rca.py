"""
rotular_rca.py — FASE 5: o RCA como professor (rotulagem automática)
=====================================================================

O QUE FAZ
---------
Pega na fila da fase 4, vai buscar ao Elasticsearch os logs reais de cada janela,
manda-a investigar pelo motor de produção (`soc_investigator.investigar_janela`) e
converte o veredicto num rótulo — **mas só quando há evidência dura que o sustente**.

PORQUE O FILTRO DE EVIDÊNCIA É OBRIGATÓRIO
-------------------------------------------
O RCA não é um oráculo: vê a mesma janela que o modelo vai treinar. Se aceitássemos
todos os veredictos, treinaríamos o aluno a imitar os enganos do professor. A auditoria
de 2026-07-24 mostrou o caminho: dos 37 "falsos positivos" do RCA, 36 tinham assinatura
dura real (precisão corrigida 99,7 %). A assinatura dura é, portanto, o árbitro — e é a
mesma lista de `scripts/auditoria/auditar_fp_rca.py`, importada, não copiada.

REGRAS DE ACEITAÇÃO
-------------------
  rótulo 1 (ataque)  — o RCA confirma E (cita uma causa-raiz com es_id real
                       OU existe assinatura dura no bloco de eventos da janela)
  rótulo 0 (normal)  — o RCA dispensa E não há assinatura dura na janela
  incerto            — tudo o resto. Fica FORA do treino: um rótulo duvidoso vale
                       menos do que nenhum (Le & Zhang, ICSE 2022).

⚠️ GPU EXCLUSIVA. Recusa-se a arrancar com o daemon ligado.
⚠️ Retomável: se for interrompido, recomeça onde ficou (lê o CSV de saída).

Uso:
    python migracao/rotular_rca.py --saida saida_migracao --limite 120
    python migracao/rotular_rca.py --saida saida_migracao --estratos A_candidato B_fronteira
"""

import argparse
import asyncio
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import RAIZ, barra, consola_utf8, _carregar  # noqa: E402
from assinaturas import TODAS as TODAS_ASSINATURAS, texto_dos_eventos  # noqa: E402
_SOC = None          # carregado só depois de fixar MCP_URL no ambiente
_ELA = None

# O índice é o DA EMPRESA. O do LMD não entra aqui: é outra organização, outro
# inventário, outros utilizadores — correlacionar os dois seria inventar factos.
INDICE = "empresa-logs-raw"


def _soc(mcp_url=None, modelo=None):
    """O soc_investigator lê MCP_URL e LLM_MODEL do ambiente à importação."""
    global _SOC
    if _SOC is None:
        import os
        if mcp_url:
            os.environ["MCP_URL"] = mcp_url
        if modelo:
            os.environ["LLM_MODEL"] = modelo
        _SOC = _carregar("_soc_investigator", "app/services/soc_investigator.py")
    return _SOC


def _elastic():
    global _ELA
    if _ELA is None:
        _ELA = _carregar("_elastic", "app/services/elastic.py")
    return _ELA


def verificar_gpu_livre():
    """Dois consumidores de VRAM = derrame WDDM = 207× mais lento, sem um único erro."""
    import psutil
    for p in psutil.process_iter():
        try:
            if "anomaly_service" in " ".join(p.cmdline() or []):
                sys.exit(f"[erro] daemon a correr (PID {p.pid}). Parar antes de continuar:\n"
                         f"       a gemma e o LogLLM juntos derramam para RAM partilhada e a\n"
                         f"       geração cai de 186,7 para 0,9 tok/s — em silêncio.")
        except Exception:
            continue


def buscar_logs_janela(host, ts_inicio, ts_fim, indice=INDICE, tamanho=128):
    """Logs reais da janela, com o es_id verdadeiro — é o que dá rastreabilidade ao RCA."""
    ela = _elastic()
    cliente = ela.get_es_client()
    corpo = {
        "query": {"bool": {"filter": [
            {"term": {"Computer.keyword": host}},
            {"range": {"SystemTime": {"gte": str(ts_inicio), "lte": str(ts_fim)}}},
        ]}},
        "sort": [{"SystemTime.keyword": {"order": "asc"}}],
    }
    res = cliente.search(index=indice, body=corpo, size=tamanho)
    logs = []
    for hit in res["hits"]["hits"]:
        doc = ela.clean_log_dict(hit.get("_source", {}))
        doc["es_id"] = hit["_id"]
        logs.append(doc)
    return logs


def classificar_veredicto(resultado, logs_raw, trace=None):
    """Regras de aceitação. Devolve (rotulo, motivo, assinaturas).

    ENDURECIDO em 2026-07-29, depois de 15 investigações de ensaio mostrarem que a
    regra anterior produzia rótulos maus nos dois sentidos: aceitava como ATAQUE
    janelas de 128 eventos benignos só porque o modelo citava um `es_id` (citar um
    evento não é prova de que ele seja malicioso), e aceitava como NORMAL janelas
    dispensadas sem o modelo ter pesquisado nada.

    As duas provas exigidas agora são as do auditor do projeto:
      - ASSINATURA DURA no bloco de eventos (técnica ATT&CK reconhecível), ou
      - PIVOT COM RESULTADOS + causa-raiz que aponta para um evento real da janela
        (o modelo procurou fora, encontrou corroboração e localizou o evento).
    Para dispensar, exige-se que tenha havido pelo menos um pivot: uma dispensa sem
    ter procurado não é evidência de nada.
    """
    texto_janela = texto_dos_eventos(logs_raw)
    assinaturas = [nome for nome, rx, _ in TODAS_ASSINATURAS if rx.search(texto_janela)]

    eventos_tool = [t for t in (trace or []) if t.get("evento") == "tool"]
    pivots = len(eventos_tool)
    pivots_uteis = sum(1 for t in eventos_tool if not t.get("vazio"))

    confirma = bool(resultado.get("attack_detected"))
    causa = str(resultado.get("root_cause_es_id") or "")
    causa_valida = causa in {str(l.get("es_id")) for l in logs_raw}

    if confirma:
        if assinaturas:
            return (1, 1, f"assinatura dura: {','.join(assinaturas[:3])}", assinaturas)
        if pivots_uteis and causa_valida:
            # o modelo procurou fora, obteve resultados e apontou um evento concreto.
            # É melhor do que nada, mas NÃO é prova de que o evento seja malicioso:
            # fica fora do rótulo estrito e é medido em separado.
            return (None, 1, "pivot com resultados + causa-raiz (sem assinatura)",
                    assinaturas)
        return (None, None, f"confirma sem prova (pivots úteis={pivots_uteis}, "
                            f"causa rastreada={causa_valida})", assinaturas)
    if assinaturas:
        return (None, None, f"dispensa mas há assinatura dura: {','.join(assinaturas[:3])}",
                assinaturas)
    if pivots == 0:
        return (None, None, "dispensa sem ter pesquisado nada", assinaturas)
    return (0, 0, f"dispensa após {pivots} pivot(s), sem sinal duro", assinaturas)


async def investigar(soc, item, logs_raw):
    """Mesmo caminho do `investigar_janela`, mas com o trace recolhido.

    O `investigar_janela` não expõe o trace; chamam-se as suas três etapas na mesma
    ordem para poder verificar se os pivots devolveram alguma coisa — que é metade da
    prova exigida pelo filtro de aceitação.
    """
    wid = f"mig_{item['anfitriao']}_{item['indice_janela']}"
    prompt, index_map = soc.construir_prompt_investigacao(wid, logs_raw, "")
    trace = []
    bruto = await soc.executar_investigacao_mcp(prompt, model=soc.LLM_MODEL,
                                                max_rounds=soc.LLM_MAX_ROUNDS,
                                                trace=trace)
    return soc.pos_processar_resposta(bruto, index_map), trace


# Ordem fixa das colunas do CSV de saída. É obrigatória porque o ficheiro é escrito em
# modo append, uma linha de cada vez: linhas com conjuntos de chaves diferentes (as de
# erro têm menos campos) produziam um CSV que nem sequer se conseguia reler.
COLUNAS = ["indice_janela", "anfitriao", "grupo", "estrato", "propagar",
           "n_janelas_grupo", "score", "Label_externo", "n_logs_es", "duracao_s",
           "pivots", "pivots_uteis", "attack_detected", "severidade", "titulo",
           "root_cause_es_id", "assinaturas_duras", "rotulo", "rotulo_fraco", "motivo"]


def ler_rotulos(caminho):
    """Lê tolerando ficheiros antigos com colunas desalinhadas."""
    try:
        return pd.read_csv(caminho)
    except Exception:
        d = pd.read_csv(caminho, on_bad_lines="skip", engine="python")
        print(f"   [aviso] {caminho.name} tinha linhas desalinhadas — recuperadas {len(d)}")
        return d


def main():
    consola_utf8()
    ap = argparse.ArgumentParser()
    ap.add_argument("--saida", default="saida_migracao")
    ap.add_argument("--indice", default=INDICE, help="índice ES DA EMPRESA")
    ap.add_argument("--mcp-url", default="http://localhost:9401/mcp", dest="mcp_url",
                    help="MCP que aponta para o índice da empresa")
    ap.add_argument("--modelo", default=None, help="modelo Ollama (default: o do .env)")
    ap.add_argument("--fila", default="fila_rotulagem.csv", help="ficheiro da fila")
    ap.add_argument("--destino", default="rotulos_rca.csv", help="CSV de saída")
    ap.add_argument("--limite", type=int, default=0, help="0 = toda a fila")
    ap.add_argument("--estratos", nargs="+", default=None,
                    help="ex.: A_candidato B_fronteira (por omissão, todos)")
    ap.add_argument("--forcar-gpu", action="store_true", dest="forcar")
    args = ap.parse_args()

    if not args.forcar:
        verificar_gpu_livre()
    soc = _soc(args.mcp_url, args.modelo)

    base = Path(args.saida)
    fila = pd.read_csv(base / "fila" / args.fila)
    janelas = pd.read_csv(base / "janelas" / "janelas_pontuadas.csv")
    destino = base / "fila" / args.destino

    if args.estratos:
        fila = fila[fila["estrato"].isin(args.estratos)]
    feitos = set()
    if destino.exists():
        ja = ler_rotulos(destino)
        # linhas 'erro' não contam como feitas: medido em 2026-07-29, uma falha do
        # Ollama produziu 420 linhas 'erro' em 25 min e a retoma saltava a fila toda
        n_erro = int((ja["rotulo"].astype(str) == "erro").sum()) if "rotulo" in ja else 0
        if n_erro:
            print(f"   {n_erro} investigações com erro descartadas — vão ser repetidas")
            ja = ja[ja["rotulo"].astype(str) != "erro"]
        # normaliza o ficheiro para a ordem canónica antes de continuar a acrescentar
        ja.reindex(columns=COLUNAS).to_csv(destino, index=False)
        feitos = set(ja["indice_janela"].astype(int).tolist())
        print(f"   retoma: {len(feitos)} investigações já feitas")
    pendentes = fila[~fila["indice_janela"].isin(feitos)]
    if args.limite:
        pendentes = pendentes.head(args.limite)

    barra(f"FASE 5 — ROTULAGEM PELO RCA ({len(pendentes)} investigações)")
    print(f"   modelo: {soc.LLM_MODEL} | MCP: {soc.MCP_URL}")
    print(f"   índice da empresa: {args.indice}")
    print(f"   estimativa: {len(pendentes)*26/60:.0f} min\n")

    escritos, t0 = 0, time.time()
    contagem = {"1": 0, "0": 0, "incerto": 0, "erro": 0}
    erros_seguidos = 0

    for n, (_, item) in enumerate(pendentes.iterrows(), 1):
        linha_janela = janelas.iloc[int(item["indice_janela"])]
        registo = {"indice_janela": int(item["indice_janela"]),
                   "anfitriao": item["anfitriao"], "grupo": item["grupo"],
                   "estrato": item["estrato"], "propagar": bool(item["propagar"]),
                   "n_janelas_grupo": int(item["n_janelas_grupo"]),
                   "score": float(item["score"]), "Label_externo": int(item["Label_externo"])}
        try:
            logs = buscar_logs_janela(item["anfitriao"], linha_janela["ts_inicio"],
                                      linha_janela["ts_fim"], indice=args.indice)
            if len(logs) < 10:
                raise RuntimeError(f"só {len(logs)} logs no ES para esta janela")
            t1 = time.time()
            resultado, trace = asyncio.run(investigar(soc, item, logs))
            rotulo, rotulo_fraco, motivo, assinaturas = classificar_veredicto(
                resultado, logs, trace)
            tools = [t for t in trace if t.get("evento") == "tool"]
            registo.update({
                "n_logs_es": len(logs), "duracao_s": round(time.time() - t1, 1),
                "pivots": len(tools),
                "pivots_uteis": sum(1 for t in tools if not t.get("vazio")),
                "attack_detected": bool(resultado.get("attack_detected")),
                "severidade": resultado.get("severity") or resultado.get("severidade"),
                "titulo": (resultado.get("title") or "")[:120],
                "root_cause_es_id": resultado.get("root_cause_es_id"),
                "assinaturas_duras": ",".join(assinaturas),
                "rotulo": rotulo if rotulo is not None else "incerto",
                "rotulo_fraco": rotulo_fraco if rotulo_fraco is not None else "incerto",
                "motivo": motivo,
            })
            chave = str(registo["rotulo"])
            contagem[chave] = contagem.get(chave, 0) + 1
            erros_seguidos = 0
        except Exception as e:
            registo.update({"rotulo": "erro", "motivo": str(e)[:200]})
            contagem["erro"] += 1
            erros_seguidos += 1

        (pd.DataFrame([registo]).reindex(columns=COLUNAS)
         .to_csv(destino, mode="a", header=not destino.exists(), index=False))
        escritos += 1
        decorrido = time.time() - t0
        print(f"   [{n}/{len(pendentes)}] {item['estrato']:<12} {item['anfitriao'][:26]:<26} "
              f"-> {str(registo['rotulo']):<8} {registo.get('motivo','')[:46]:<46} "
              f"({decorrido/n:.0f} s/inv, faltam {(len(pendentes)-n)*decorrido/n/60:.0f} min)",
              flush=True)
        if erros_seguidos >= 10:
            sys.exit(f"[erro] {erros_seguidos} investigações falhadas seguidas — falha "
                     f"sistémica (Ollama/MCP/ES em baixo?), a abortar para não queimar "
                     f"a fila. Última causa: {registo.get('motivo','')}. "
                     f"Corrigir e relançar: a retoma repete as falhadas.")

    barra("RESUMO DA ROTULAGEM")
    for k, v in contagem.items():
        print(f"   rótulo {k:<8} {v}")
    print(f"\n   aceites: {contagem['1']+contagem['0']}/{escritos} "
          f"({(contagem['1']+contagem['0'])*100/max(escritos,1):.0f} %)")
    print(f"   ficheiro: {destino}")


if __name__ == "__main__":
    main()
