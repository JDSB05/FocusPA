# -*- coding: utf-8 -*-
"""
Teste live do RCA (tarefas 3 e 7 de 18/07/2026): janela sintética de ataque
(RDP lateral movement + acesso ao LSASS) → investigar_janela → verifica que o
relatório traz log (refs #n), causa raiz, mitigação (summary+steps) e
alinhamento com as políticas ingeridas no Chroma.

Requisitos: MCP server na :9400, Ollama com o modelo do RCA, GPU livre.
Uso: python scripts/operacao/testar_rca_mitigacao.py
"""
import sys
sys.stdout.reconfigure(encoding="utf-8")

import asyncio
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.services.soc_investigator import investigar_janela  # noqa: E402

HOST = "WINDOWS10EVAL.stefania.local"
JANELA = [
    {"es_id": "teste-0001", "EventID": 1, "SystemTime": "2021-09-08 01:30:02.100000",
     "User": "STEFANIA\\stefania", "Computer": HOST,
     "Image": "C:\\Windows\\System32\\mstsc.exe",
     "CommandLine": "mstsc.exe /v:192.168.1.13",
     "ParentImage": "C:\\Windows\\explorer.exe"},
    {"es_id": "teste-0002", "EventID": 22, "SystemTime": "2021-09-08 01:30:03.500000",
     "User": "STEFANIA\\stefania", "Computer": HOST,
     "Image": "C:\\Windows\\System32\\mstsc.exe", "QueryName": "win-dc-128.attackrange.local"},
    {"es_id": "teste-0003", "EventID": 3, "SystemTime": "2021-09-08 01:30:04.900000",
     "User": "STEFANIA\\stefania", "Computer": HOST,
     "Image": "C:\\Windows\\System32\\mstsc.exe",
     "DestinationIp": "192.168.1.13", "DestinationPort": "3389"},
    {"es_id": "teste-0004", "EventID": 10, "SystemTime": "2021-09-08 01:31:10.200000",
     "User": "STEFANIA\\stefania", "Computer": HOST,
     "SourceImage": "C:\\Users\\stefania\\Downloads\\procdump64.exe",
     "TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1fffff"},
] + [
    {"es_id": f"teste-ruido-{i:04d}", "EventID": 7,
     "SystemTime": f"2021-09-08 01:29:{i % 60:02d}.000000",
     "Computer": HOST, "Image": "C:\\Windows\\System32\\svchost.exe"}
    for i in range(20)
]


async def main():
    print(f"[*] A investigar janela sintética ({len(JANELA)} eventos) com o RCA...")
    resultado = await investigar_janela("win_teste_mitigacao", JANELA)

    print("\n" + "=" * 70)
    print(" RESULTADO")
    print("=" * 70)
    print(f"attack_detected : {resultado['attack_detected']}")
    print(f"severity        : {resultado['severity']}")
    print(f"root_cause_es_id: {resultado['root_cause_es_id']}")
    print(f"title           : {resultado['title']}")

    mit = resultado.get("mitigation")
    print(f"\nmitigation.summary: {(mit or {}).get('summary')}")
    for i, passo in enumerate((mit or {}).get("steps") or [], 1):
        print(f"  passo {i}: {passo}")

    pa = (resultado.get("data") or {}).get("policy_alignment") or {}
    print(f"\npolicy_alignment: violação={pa.get('is_policy_violation')} | "
          f"políticas={pa.get('violated_policies')}")
    print(f"razão: {pa.get('reason')}")

    print("\n--- CHECKLIST DA TAREFA 3 ---")
    report = resultado.get("report") or ""
    checks = {
        "log/evidência (refs #n no report)": "[ID:" in report or "#1" in report,
        "causa raiz resolvida (es_id)": bool(resultado.get("root_cause_es_id")),
        "como mitigar (summary)": bool((mit or {}).get("summary")),
        "passos de mitigação (steps)": bool((mit or {}).get("steps")),
        "secção '## Mitigação' no report": "## Mitigação" in report,
        "quebra de política identificada": pa.get("is_policy_violation") is True,
    }
    for nome, ok in checks.items():
        print(f"  {'✔' if ok else '✘'} {nome}")

    debug = PROJECT_ROOT / "logs" / "teste_rca_mitigacao.json"
    debug.write_text(json.dumps(resultado, ensure_ascii=False, indent=2, default=str),
                     encoding="utf-8")
    print(f"\n[+] Resultado completo em {debug}")


if __name__ == "__main__":
    asyncio.run(main())
