"""
indexar.py — FASE 0.5: os logs da empresa no índice DELA
=========================================================

PORQUE ISTO EXISTE
------------------
O 2.º estágio não classifica texto: investiga. O que lhe dá 99,7 % de precisão corrigida
são os *pivots* — procurar no armazém de logs o que aconteceu à volta do evento suspeito
(mesmo processo, mesma máquina, ±60 min). Sem armazém pesquisável não há pivots, e sem
pivots o RCA é só um classificador caro.

Por isso a migração tem de indexar os logs da empresa **num índice próprio**. O índice do
LMD não entra nisto para nada: é outra organização, outro inventário, outros utilizadores.
Misturá-los faria o RCA correlacionar eventos de duas empresas diferentes.

O QUE FAZ
---------
- lê a mesma pasta que a fase 0 (CSV/JSON/JSONL, colunas detetadas automaticamente);
- renomeia os campos para os nomes Sysmon canónicos, que são os que as ferramentas MCP
  procuram (`Image`, `CommandLine`, `Computer`, `SystemTime`, `EventID`...);
- cria o índice com o MAPPING de `reingest_lmd_index.py` (importado, não copiado) — é
  esse mapping que faz de `SystemTime` uma data nativa, sem a qual os pivots temporais
  falham em silêncio;
- indexa em bulk e verifica no fim.

Uso:
    python migracao/indexar.py --logs <pasta> --indice empresa-x-logs-raw
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import _carregar, barra, consola_utf8  # noqa: E402
from ingestao import _ler_ficheiro, EXTENSOES, mapear_colunas  # noqa: E402

_REING = _carregar("_reingest", "reingest_lmd_index.py")

# campos que não fazem sentido indexar (ruído do exportador)
IGNORAR = {"Unnamed: 0"}


def _docs(pasta, indice):
    total = 0
    for fich in sorted(p for p in Path(pasta).rglob("*") if p.suffix.lower() in EXTENSOES):
        for bloco in _ler_ficheiro(fich):
            mapa = mapear_colunas(bloco.columns)
            # inverso do mapa: coluna original -> nome canónico Sysmon
            renomear = {orig: can for can, orig in mapa.items()}
            bloco = bloco.rename(columns=renomear)
            for registo in bloco.to_dict("records"):
                doc = {}
                for k, v in registo.items():
                    if k in IGNORAR or v is None or (isinstance(v, float) and pd.isna(v)):
                        continue
                    valor = _REING._clean_val(str(v))
                    if valor not in ("", "nan", "-"):
                        doc[k] = valor
                if "Computer" not in doc or "SystemTime" not in doc:
                    continue
                doc["origem_ficheiro"] = fich.name
                total += 1
                yield {"_index": indice, "_source": doc}
                if total % 20000 == 0:
                    print(f"   ... {total} documentos", end="\r", flush=True)


def indexar(pasta_logs, indice, recriar=True):
    from elasticsearch import Elasticsearch, helpers

    es = Elasticsearch("http://localhost:9200", request_timeout=120)
    if recriar and es.indices.exists(index=indice):
        print(f"   a apagar índice existente '{indice}'")
        es.indices.delete(index=indice)
    if not es.indices.exists(index=indice):
        es.indices.create(index=indice, body=_REING.MAPPING)
        print(f"   índice '{indice}' criado com mapping de datas nativo")

    ok, erros = 0, 0
    for sucesso, item in helpers.streaming_bulk(es, _docs(pasta_logs, indice),
                                                chunk_size=2000, max_retries=3,
                                                raise_on_error=False):
        ok += bool(sucesso)
        erros += not sucesso
        if erros and erros <= 3:
            print(f"\n   [aviso] falha ao indexar: {str(item)[:180]}")

    es.indices.put_settings(index=indice, body={"refresh_interval": "1s"})
    es.indices.refresh(index=indice)
    total = es.count(index=indice)["count"]
    com_data = es.count(index=indice, body={"query": {"exists": {"field": "SystemTime"}}})["count"]
    hosts = es.search(index=indice, size=0, body={"aggs": {"h": {"terms": {
        "field": "Computer.keyword", "size": 20}}}})["aggregations"]["h"]["buckets"]

    print(f"\n   indexados {ok} (erros {erros}) | total no índice: {total}")
    print(f"   com SystemTime nativo: {com_data} ({com_data*100/max(total,1):.1f} %)")
    for b in hosts:
        print(f"      {b['key']:<40} {b['doc_count']}")
    return {"indice": indice, "documentos": total, "com_data": com_data,
            "anfitrioes": {b["key"]: b["doc_count"] for b in hosts}}


def main():
    consola_utf8()
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", required=True)
    ap.add_argument("--indice", required=True)
    ap.add_argument("--manter", action="store_true",
                    help="não apagar o índice se já existir")
    args = ap.parse_args()
    barra(f"INDEXAÇÃO DOS LOGS DA EMPRESA -> {args.indice}")
    indexar(args.logs, args.indice, recriar=not args.manter)


if __name__ == "__main__":
    main()
