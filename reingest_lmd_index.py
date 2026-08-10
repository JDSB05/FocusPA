"""
reingest_lmd_index.py
=====================
Reconstrói o índice LMD no Elasticsearch com um mapping temporal NATIVO.

Porquê (auditoria RCA de 2026-07-07, rca_20260707.jsonl):
  - 98.6% das pesquisas temporais do es_log_search_tool devolviam 0 resultados.
  - Os docs devolvidos pela ferramenta mostravam timestamps degenerados
    ('20:00.1', 'N/A') — herdados de uma ingestão antiga em que
    @timestamp = UtcTime, e o UtcTime do CSV vem mutilado pelo Excel
    ('50:58.1'), e/ou de docs sem a coluna SystemTime.
  - O CSV de origem tem SystemTime completo ('2021-09-07 10:43:23.099812')
    em 100% das linhas — o problema está no índice, não nos dados.

O que este script faz:
  1. Diagnóstico: lista índices existentes e cobertura de SystemTime.
  2. Apaga e recria o índice com mapping explícito:
       - SystemTime  → date (com subcampo .keyword para compatibilidade
                       com os sorts lexicográficos existentes)
       - @timestamp  → date, derivado do SystemTime (ISO-8601)
       - restantes campos → dinâmico (text + .keyword), date_detection off
  3. Ingestão em streaming (csv.DictReader — não carrega 1.5 GB em RAM),
     omitindo campos vazios (payloads mais pequenos nas pesquisas MCP).
  4. Verificação final: contagem, min/max de SystemTime e uma range query
     de teste na janela conhecida do dataset (2021-09-07 10:00–11:00).

Uso:
    python reingest_lmd_index.py --diagnostico          # só olhar, não mexe
    python reingest_lmd_index.py --yes                  # reconstruir
    python reingest_lmd_index.py --yes --index outro-nome --csv caminho.csv
"""

import argparse
import csv
import os
import sys

from elasticsearch import Elasticsearch, helpers

DEFAULT_CSV = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "LMD", "LMD-2023 [2.3M Elements][Labelled]checked.csv",
)
DEFAULT_INDEX = os.environ.get(
    "ELASTICSEARCH_INDEX", os.environ.get("LMD_INDEX_NAME", "lmd-windows-logs-raw")
)
ES_URL = os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200")

# Mesmo formato aceite pelo mcp_server.py nas range queries.
FORMATO_SYSTEMTIME = (
    "yyyy-MM-dd HH:mm:ss.SSSSSS||yyyy-MM-dd HH:mm:ss.SSS||"
    "yyyy-MM-dd HH:mm:ss||strict_date_optional_time"
)

MAPPING = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
        "refresh_interval": "30s",  # ingestão mais rápida; reposto no fim
    },
    "mappings": {
        # SIDs, IPs, hashes e datas mutiladas do Excel não devem ser
        # adivinhados pelo Elastic — só SystemTime/@timestamp são datas.
        "date_detection": False,
        "properties": {
            "SystemTime": {
                "type": "date",
                "format": FORMATO_SYSTEMTIME,
                # Subcampo keyword: mantém a compatibilidade com os sorts
                # 'SystemTime.keyword' de elastic.py / código existente.
                "fields": {"keyword": {"type": "keyword", "ignore_above": 64}},
            },
            "@timestamp": {"type": "date"},
        },
        "dynamic_templates": [
            {
                "strings_como_text_keyword": {
                    "match_mapping_type": "string",
                    "mapping": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}},
                    },
                }
            }
        ],
    },
}

_VAZIOS = {"", "nan", "NaN", "None"}


def diagnostico(es: Elasticsearch) -> None:
    print(f"\n=== DIAGNÓSTICO ({ES_URL}) ===")
    try:
        indices = es.cat.indices(format="json")
    except Exception as e:
        print(f"[ERRO] Não foi possível listar índices: {e}")
        return
    for ix in sorted(indices, key=lambda i: i.get("index", "")):
        nome = ix.get("index", "?")
        if nome.startswith("."):
            continue
        try:
            total = es.count(index=nome)["count"]
            com_st = es.count(
                index=nome, body={"query": {"exists": {"field": "SystemTime"}}}
            )["count"]
            tipo = (
                es.indices.get_mapping(index=nome)[nome]["mappings"]
                .get("properties", {})
                .get("SystemTime", {})
                .get("type", "—")
            )
            marca = "✓" if (total and com_st == total and tipo == "date") else "✗"
            print(
                f" {marca} {nome}: {total} docs | SystemTime em {com_st} "
                f"({100.0*com_st/total if total else 0:.1f}%) | mapping: {tipo}"
            )
        except Exception as e:
            print(f" ? {nome}: {e}")
    print(
        "\nO índice usado pelo pipeline é definido por ELASTICSEARCH_INDEX / "
        f"LMD_INDEX_NAME (atual: '{DEFAULT_INDEX}'). Confirma que o daemon e o "
        "mcp_server.py apontam para o MESMO índice.\n"
    )


def _clean_val(v: str) -> str:
    if not isinstance(v, str):
        return v
    val = v.strip()
    if val.endswith(".0") and val[:-2].replace("-", "").isdigit():
        return val[:-2]
    return val


def gerar_docs(caminho_csv: str, index_name: str):
    print(f"[*] A ler {caminho_csv}...")
    csv.field_size_limit(2**31 - 1)
    with open(caminho_csv, newline="", encoding="utf-8", errors="replace") as fh:
        for n, row in enumerate(csv.DictReader(fh), 1):
            st = (row.get("SystemTime") or "").strip()
            doc = {
                k: _clean_val(v)
                for k, v in row.items()
                if k and v is not None and v.strip() not in _VAZIOS
            }
            if st:
                # @timestamp nativo derivado do SystemTime (ISO-8601), em vez
                # do UtcTime mutilado pelo Excel ('50:58.1').
                doc["@timestamp"] = st.replace(" ", "T")
            else:
                # Sem SystemTime não há como posicionar o doc no tempo — o
                # campo fica ausente (não inventamos datas).
                doc.pop("@timestamp", None)
            if n % 100_000 == 0:
                print(f"  ... {n} linhas lidas")
            yield {"_index": index_name, "_source": doc}


def reingerir(es: Elasticsearch, index_name: str, caminho_csv: str) -> None:
    if es.indices.exists(index=index_name):
        print(f"[*] A apagar índice existente '{index_name}'...")
        es.indices.delete(index=index_name)
    print(f"[*] A criar '{index_name}' com mapping de datas nativo...")
    es.indices.create(index=index_name, body=MAPPING)

    print(f"[*] A ingerir {caminho_csv} em streaming...")
    ok, erros = 0, 0
    for sucesso, item in helpers.streaming_bulk(
        es,
        gerar_docs(caminho_csv, index_name),
        chunk_size=2000,
        raise_on_error=False,
        max_retries=3,
    ):
        if sucesso:
            ok += 1
        else:
            erros += 1
            if erros <= 5:
                print(f"[ERRO ingest] {item}")

    es.indices.put_settings(index=index_name, body={"refresh_interval": "1s"})
    es.indices.refresh(index=index_name)
    print(f"\n[✓] Ingestão concluída: {ok} docs | {erros} erros")


def verificar(es: Elasticsearch, index_name: str) -> None:
    print("\n=== VERIFICAÇÃO ===")
    total = es.count(index=index_name)["count"]
    com_st = es.count(
        index=index_name, body={"query": {"exists": {"field": "SystemTime"}}}
    )["count"]
    print(f"Docs: {total} | com SystemTime: {com_st}")

    aggs = es.search(
        index=index_name,
        body={
            "size": 0,
            "aggs": {
                "min_st": {"min": {"field": "SystemTime", "format": "yyyy-MM-dd HH:mm:ss"}},
                "max_st": {"max": {"field": "SystemTime", "format": "yyyy-MM-dd HH:mm:ss"}},
            },
        },
    )["aggregations"]
    print(f"SystemTime: {aggs['min_st'].get('value_as_string')} → {aggs['max_st'].get('value_as_string')}")

    # A query que falhava sistematicamente na sessão auditada (ronda 4 da
    # janela a778b217): dia completo 2021-09-07 em formato ISO com T e Z.
    teste = es.count(
        index=index_name,
        body={
            "query": {
                "range": {
                    "SystemTime": {
                        "gte": "2021-09-07T00:00:00.000Z",
                        "lte": "2021-09-07T23:59:59.000Z",
                        "format": "strict_date_optional_time",
                    }
                }
            }
        },
    )["count"]
    estado = "✓ PASSOU" if teste > 0 else "✗ FALHOU"
    print(f"Range query ISO de teste (dia 2021-09-07): {teste} docs — {estado}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[2])
    ap.add_argument("--csv", default=DEFAULT_CSV)
    ap.add_argument("--index", default=DEFAULT_INDEX)
    ap.add_argument("--yes", action="store_true", help="confirma a reconstrução (APAGA o índice)")
    ap.add_argument("--diagnostico", action="store_true", help="só diagnóstico, não altera nada")
    args = ap.parse_args()

    es = Elasticsearch(ES_URL)
    diagnostico(es)
    if args.diagnostico:
        return

    if not os.path.exists(args.csv):
        sys.exit(f"[ERRO] CSV não encontrado: {args.csv}")
    if not args.yes:
        resp = input(f"Reconstruir '{args.index}' a partir de {os.path.basename(args.csv)}? (escreve 'sim'): ")
        if resp.strip().lower() != "sim":
            sys.exit("Cancelado.")

    reingerir(es, args.index, args.csv)
    verificar(es, args.index)
    print(
        "\nNOTA: o daemon usa search_after com cursor em memória — reinicia o "
        "anomaly_service e o mcp_server depois da re-ingestão."
    )


if __name__ == "__main__":
    main()
