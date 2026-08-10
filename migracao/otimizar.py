"""
otimizar.py — procura automática da melhor configuração, dentro de um orçamento
================================================================================

O PROBLEMA QUE RESOLVE
----------------------
O orquestrador treinava uma vez, com uma configuração fixa, e dizia "não bate o piso"
sem tentar mais nada. Mas as causas do insucesso são conhecidas e endereçáveis: poucos
positivos no corpus, negativos que vêm todos da linha de base, e uma inicialização que
pode ou não ser a melhor. Este módulo transforma esse diagnóstico em ação: **prova
configurações, mede, e se o que falta forem rótulos, vai buscar mais.**

COMO SE ESCOLHE SEM SE ENGANAR A SI PRÓPRIO
-------------------------------------------
No momento em que se comparam N configurações e se fica com a melhor, o conjunto usado
nessa comparação deixa de medir desempenho — mede a sorte de quem procurou. Por isso o
corpus produz **três** partições e a regra aqui é absoluta:

  treino   → ajusta os pesos
  seleção  → decide qual configuração vence. Vista muitas vezes, e por isso queimada
  teste    → tocado **uma única vez**, no fim, só pela vencedora. É o número reportável

Se o teste fosse usado para escolher, o valor final seria otimista por construção e não
se saberia quanto. É o mesmo erro que a regra do piso trivial evita noutra dimensão.

O QUE VARIA, E PORQUÊ SÓ ISTO
------------------------------
- **Inicialização** (`lmd` / `zero`): é a variável com maior efeito medido — 0,8093
  contra 0,4554 de AUC dentro da máquina, com o mesmo corpus. Custa 1,3 min por treino.
- **Critério do rótulo** (`estrito` / `fraco`): o estrito exige assinatura ATT&CK; o
  fraco aceita também pivot com resultados mais causa-raiz rastreada. Mais positivos,
  rótulos menos seguros — é uma troca que só se resolve medindo.
- **Negativos da linha de base** (`--max-limpo`): demasiados desequilibram o corpus e
  concentram os normais no período inicial, o que abre a porta a um atalho temporal.

Não se procuram hiperparâmetros de treino (taxa de aprendizagem, épocas): com corpora
desta dimensão o efeito é ruído face às três variáveis acima, e cada tentativa custaria
o mesmo que uma ronda inteira.

QUANDO É QUE VAI BUSCAR MAIS RÓTULOS
-------------------------------------
Se a melhor configuração da ronda não bater o piso trivial **e** o diagnóstico apontar
para escassez (poucos positivos, ou negativos só da linha de base), a ronda seguinte
investiga mais fila antes de voltar a treinar. É a única forma de melhorar que os dados
sustentam: mais dados da própria organização, não mais afinação.

O ciclo pára quando o critério de adoção é atingido, quando o orçamento de GPU se
esgota, ou quando uma ronda não melhora nada — o que evita gastar horas a repetir.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pandas as pd  # noqa: E402

from comum import barra, escrever_json  # noqa: E402

RITMO_RCA_HORA = 110
MIN_POSITIVOS_BOM = 40      # abaixo disto, o diagnóstico é "faltam rótulos"


class Otimizador:
    def __init__(self, base, empresa, indice, mcp_url, args):
        self.base = Path(base)
        self.empresa, self.indice, self.mcp_url = empresa, indice, mcp_url
        self.args = args
        self.historico = []
        self.t0 = time.time()

    # -- utilitários --------------------------------------------------------
    def _correr(self, script, *argumentos):
        cmd = [sys.executable, str(Path(__file__).parent / script), *map(str, argumentos)]
        return subprocess.run(cmd, text=True).returncode

    def _horas_gastas(self):
        return (time.time() - self.t0) / 3600

    def _orcamento_resta(self):
        return max(0.0, self.args.max_horas - self._horas_gastas())

    def _diagnostico_corpus(self):
        """O que falta ao corpus, em linguagem acionável."""
        tr = pd.read_csv(self.base / "corpus" / "treino.csv")
        n1 = int((tr["Label"] == 1).sum())
        n0 = int((tr["Label"] == 0).sum())
        com_ambas = [h for h, g in tr.groupby("Computer") if g["Label"].nunique() > 1]
        neg_oper = int(((tr["Label"] == 0) & (tr["origem"] != "limpo")).sum())
        falhas = []
        if n1 < MIN_POSITIVOS_BOM:
            falhas.append(f"poucos positivos ({n1})")
        if not com_ambas:
            falhas.append("nenhuma máquina com as duas classes")
        if neg_oper < 10:
            falhas.append(f"quase nenhum negativo do período operacional ({neg_oper})")
        return {"positivos": n1, "negativos": n0, "negativos_operacionais": neg_oper,
                "maquinas_com_ambas": com_ambas, "falta": falhas}

    # -- passos -------------------------------------------------------------
    def construir_corpus(self, rotulo, max_limpo):
        return self._correr("corpus.py", "--saida", self.base,
                            "--rotulo", "rotulo" if rotulo == "estrito" else "rotulo_fraco",
                            "--max-limpo", max_limpo) == 0

    def treinar(self, base_init, etiqueta):
        destino = (Path(self.args.pasta_modelos) /
                   f"resultados_{self.empresa}_{etiqueta}")
        cod = self._correr("treinar_lora.py",
                           "--corpus", self.base / "corpus" / "treino.csv",
                           "--saida", destino, "--base", base_init,
                           *(["--forcar-gpu"] if self.args.forcar else []))
        return destino if cod == 0 else None

    def avaliar(self, modelo, etiqueta, conjunto):
        cod = self._correr("avaliar.py", "--saida", self.base,
                           "--modelos", f"{etiqueta}={modelo}", "--conjunto", conjunto)
        if cod != 0:
            return None
        res = json.loads((self.base / "relatorios" / "avaliacao.json")
                         .read_text(encoding="utf-8"))
        # piso = maximo sobre os triviais (2026-08-01); cai para o gzip se
        # o relatorio for de uma execucao anterior a essa mudanca
        _piso = res.get("piso trivial (sem treino)") or \
            res.get("piso gzip (sem treino)", {})
        # o piso tem de ser lido contra a MESMA referência da decisão:
        # contra o rótulo automático para escolher, contra a verdade para reportar
        # AUC EFETIVA: max(auc, 1-auc). Um piso de 0,06 não significa "o compressor
        # não distingue" — significa distinguir ao contrário, e um controlo mede a
        # informação disponível, não a convenção de sinal. Sem isto o critério de
        # adoção dá falsos positivos (medido no OpTC, 2026-07-31).
        def _ef(v):
            return max(v, 1 - v) if v is not None else None
        piso_auto = _ef(_piso.get("auc_auto"))
        piso = _ef(_piso.get("auc_verdade"))
        r = res.get(etiqueta, {})
        por_host = r.get("por_anfitriao") or {}
        # A métrica que decide é a AUC DENTRO da máquina — nunca a agregada, porque com
        # prevalências diferentes por máquina a agregada mede separação entre máquinas.
        # E é contra o RÓTULO AUTOMÁTICO, porque é o único que existe numa organização
        # real; a verdade, quando existe, é só para reportar no fim.
        dentro_auto = min((v["auc_auto"] for v in por_host.values() if "auc_auto" in v),
                          default=None)
        dentro_verdade = min((v["auc_verdade"] for v in por_host.values()
                              if "auc_verdade" in v), default=None)
        minoria = min((v.get("minoria_auto", 0) for v in por_host.values()
                       if "auc_auto" in v), default=0)
        return {"auc_agregada": r.get("auc_verdade"), "auc_dentro": dentro_auto,
                "auc_dentro_verdade": dentro_verdade, "minoria": minoria,
                "piso": piso, "piso_auto": piso_auto, "por_anfitriao": por_host,
                "operacao": r.get("operacao_vs_verdade")}

    def mais_rotulos(self, quantas):
        """Investiga mais fila. É a única melhoria que os dados sustentam."""
        horas = quantas / RITMO_RCA_HORA
        if horas > self._orcamento_resta():
            quantas = int(self._orcamento_resta() * RITMO_RCA_HORA)
            if quantas < 20:
                return False
        barra(f"MAIS RÓTULOS — {quantas} investigações "
              f"(~{quantas/RITMO_RCA_HORA:.1f} h; restam {self._orcamento_resta():.1f} h)")
        return self._correr("rotular_rca.py", "--saida", self.base,
                            "--indice", self.indice, "--mcp-url", self.mcp_url,
                            "--limite", quantas,
                            *(["--forcar-gpu"] if self.args.forcar else [])) == 0

    # -- ciclo --------------------------------------------------------------
    def correr(self):
        melhor = None
        for ronda in range(1, self.args.max_rondas + 1):
            barra(f"RONDA {ronda} DE {self.args.max_rondas} "
                  f"— orçamento restante {self._orcamento_resta():.1f} h")

            candidatos = []
            for rotulo in self.args.rotulos:
                if not self.construir_corpus(rotulo, self.args.max_limpo):
                    print(f"   [aviso] corpus '{rotulo}' falhou; ignorado")
                    continue
                diag = self._diagnostico_corpus()
                print(f"\n   corpus '{rotulo}': {diag['positivos']} positivos, "
                      f"{diag['negativos']} negativos "
                      f"({diag['negativos_operacionais']} operacionais), "
                      f"{len(diag['maquinas_com_ambas'])} máquina(s) com ambas as classes")
                if not diag["maquinas_com_ambas"]:
                    print("   -> sem máquina com as duas classes: treinar aqui só "
                          "ensinaria a distinguir máquinas. Configuração descartada.")
                    continue
                for base_init in self.args.bases:
                    etiqueta = f"r{ronda}_{rotulo}_{base_init}"
                    print(f"\n   >>> {etiqueta}")
                    modelo = self.treinar(base_init, etiqueta)
                    if modelo is None:
                        continue
                    m = self.avaliar(modelo, etiqueta, "selecao")
                    if m is None or m["auc_dentro"] is None:
                        print("   [aviso] sem AUC dentro da máquina; ignorado")
                        continue
                    m.update({"etiqueta": etiqueta, "rotulo": rotulo,
                              "base": base_init, "modelo": str(modelo),
                              "ronda": ronda, "diagnostico": diag})
                    candidatos.append(m)
                    aviso = ("  ⚠️ só " + str(m["minoria"]) + " janelas da classe "
                             "menor: valor pouco fiável") if m["minoria"] < 5 else ""
                    pa = m.get("piso_auto")
                    print(f"   seleção: AUC dentro da máquina {m['auc_dentro']:.4f}"
                          f"{f' (piso {pa:.4f})' if pa is not None else ''}{aviso}")

            if not candidatos:
                print("\n   nenhuma configuração treinável nesta ronda")
            else:
                vencedor = max(candidatos, key=lambda c: c["auc_dentro"])
                self.historico.extend(candidatos)
                print(f"\n   melhor da ronda: {vencedor['etiqueta']} "
                      f"({vencedor['auc_dentro']:.4f})")
                if melhor is None or vencedor["auc_dentro"] > melhor["auc_dentro"]:
                    melhor = vencedor
                elif vencedor["auc_dentro"] <= melhor["auc_dentro"] + 0.005:
                    print("   sem melhoria face à ronda anterior — parar aqui evita "
                          "gastar orçamento a repetir")
                    break

                if (melhor.get("piso_auto") is not None
                        and melhor["auc_dentro"] > melhor["piso_auto"]):
                    print("\n   critério de adoção atingido na seleção — parar")
                    break

            # não atingiu: o que falta são rótulos?
            if self._orcamento_resta() <= 0.2:
                print("\n   orçamento esgotado")
                break
            # o diagnóstico tem de ser o do corpus VENCEDOR, não o do último construído
            diag = (melhor.get("diagnostico") if melhor else None) or self._diagnostico_corpus()
            if diag["falta"]:
                print(f"\n   diagnóstico: {'; '.join(diag['falta'])}")
                if not self.mais_rotulos(self.args.lote_rotulos):
                    print("   não foi possível obter mais rótulos — parar")
                    break
            else:
                print("\n   o corpus já não é o fator limitante e nenhuma configuração "
                      "bateu o piso — parar")
                break

        return self.finalizar(melhor)

    def finalizar(self, melhor):
        barra("RESULTADO FINAL")
        if melhor is None:
            print("   nenhuma configuração viável foi treinada")
            escrever_json(self.base / "relatorios" / "otimizacao.json",
                          {"vencedor": None, "historico": self.historico})
            return None

        print(f"   configuração vencedora : {melhor['etiqueta']}")
        print(f"      corpus              : rótulo {melhor['rotulo']}")
        print(f"      inicialização       : {melhor['base']}")
        print(f"      AUC na seleção      : {melhor['auc_dentro']:.4f} "
              f"(contra o rótulo automático)")
        print(f"\n   a medir no conjunto de TESTE (primeira e única vez)...", flush=True)
        final = self.avaliar(melhor["modelo"], "final", "teste")

        if final and final["auc_dentro"] is not None:
            print(f"\n   AUC dentro da máquina : {final['auc_dentro']:.4f}")
            print(f"   piso trivial          : {final['piso']:.4f}")
            if final["operacao"]:
                o = final["operacao"]
                print(f"   ponto de operação     : precisão {o['precisao']*100:.1f} % | "
                      f"recall {o['recall']*100:.1f} % | F1 {o['f1']*100:.1f} %")
            # o critério usa a verdade quando ela existe (ensaio) e o rótulo
            # automático quando não existe (produção)
            ref = (final.get("auc_dentro_verdade")
                   if final.get("auc_dentro_verdade") is not None else final["auc_dentro"])
            adotar = ref > final["piso"]
            print(f"\n   {'ADOTAR' if adotar else 'NÃO ADOTAR'}: "
                  + ("bate o piso trivial dentro da máquina que contém as duas classes."
                     if adotar else
                     "não bate o piso trivial. O modelo não acrescenta capacidade "
                     "discriminante acima de uma linha de compressão."))
            if not adotar:
                d = melhor["diagnostico"]
                print(f"   o que falta: {'; '.join(d['falta']) or 'não é escassez de dados'}")
                print(f"   custo estimado para corrigir: "
                      f"{self.args.lote_rotulos/RITMO_RCA_HORA:.1f} h de investigação")
        escrever_json(self.base / "relatorios" / "otimizacao.json",
                      {"vencedor": melhor, "final_no_teste": final,
                       "historico": self.historico,
                       "horas_gastas": round(self._horas_gastas(), 2)})
        print(f"\n   detalhe: {self.base / 'relatorios' / 'otimizacao.json'}")
        return melhor
