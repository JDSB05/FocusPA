"""
migrar_tudo.py — a migração inteira, de uma pasta de logs a um detetor avaliado
===============================================================================

    python migracao/migrar_tudo.py --logs "D:/logs_empresa" --empresa acme

Faz tudo por ordem: ingestão, perfil, detetores de uma classe, gates, fila de
investigação, indexação no Elasticsearch, arranque do servidor MCP, rotulagem pelo
investigador, construção do corpus, treino do detetor e avaliação final.

PORQUE OS GATES DECIDEM EM VEZ DE SÓ FALHAREM
----------------------------------------------
Um gate que apenas devolve "reprovado" obriga a intervenção humana em cada tropeço e,
pior, tenta o operador a desligá-lo. Um gate que apenas avisa não serve para nada: o
processo continua e treina-se sobre lixo. A saída é o gate ter uma **remediação
declarada**: sabe o que fazer quando a condição falha, aplica-o quando é seguro, e
explica sempre o que decidiu e porquê.

Três severidades, e a diferença entre elas é o que está em risco:

  AVISO      — o processo continua. A condição afeta a interpretação dos resultados,
               não a sua validade (exemplo: o atalho de ambiente é alto, o que limita a
               leitura da AUC agregada mas não impede treinar).
  REMEDIADO  — a condição falhou e há uma correção automática segura, que é aplicada e
               registada (exemplo: uma máquina cuja linha de base o investigador
               reprova deixa de ser fonte de exemplos normais).
  BLOQUEIO   — treinar seria produzir um modelo sem significado. O processo pára com o
               diagnóstico e a ação sugerida (exemplo: nenhuma máquina tem as duas
               classes; o modelo só poderia aprender a distinguir máquinas).

A regra que governa tudo isto: **nenhuma condição que invalide o resultado é
contornável por omissão.** O `--forcar` existe para experimentação e escreve no
relatório que foi usado.

RETOMÁVEL
---------
Cada fase grava o seu resultado e é saltada se já estiver feita. Uma interrupção na
rotulagem — a fase longa — retoma na investigação seguinte, não no início.
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pandas as pd  # noqa: E402

from comum import RAIZ, barra, consola_utf8, escrever_json, pastas_saida  # noqa: E402

# --- limiares dos gates, todos com origem medida ---------------------------
MIN_ANFITRIOES_LIMPOS = 1     # máquinas aprovadas na auditoria da linha de base
MIN_POSITIVOS = 8             # janelas de ataque no treino
MIN_NEGATIVOS = 30            # janelas normais no treino
MAX_FRACAO_FALLBACK = 0.5     # máquinas sem detetor próprio
RITMO_RCA_HORA = 110          # investigações/hora medidas (739 em 6h45)


class Decisao:
    """Resultado de um gate: severidade, o que se observou e o que se decidiu."""

    def __init__(self, nome, severidade, observado, decisao, accao=None):
        self.nome, self.severidade = nome, severidade
        self.observado, self.decisao, self.accao = observado, decisao, accao

    def __str__(self):
        icone = {"OK": "  ok    ", "AVISO": "  aviso ", "REMEDIADO": "  corrig",
                 "BLOQUEIO": "  PARA  "}[self.severidade]
        s = f"{icone} {self.nome}\n           observado: {self.observado}\n" \
            f"           decisão  : {self.decisao}"
        if self.accao:
            s += f"\n           ação     : {self.accao}"
        return s

    def json(self):
        return {"gate": self.nome, "severidade": self.severidade,
                "observado": self.observado, "decisao": self.decisao,
                "accao": self.accao}


class Migracao:
    def __init__(self, args):
        self.args = args
        self.p = pastas_saida(args.saida)
        self.decisoes = []
        self.t0 = time.time()
        self.estado_path = self.p["base"] / "estado.json"
        self.estado = (json.loads(self.estado_path.read_text(encoding="utf-8"))
                       if self.estado_path.exists() else {})

    # -- infraestrutura -----------------------------------------------------
    def marcar(self, fase, **info):
        self.estado[fase] = {"concluida": True, "quando": time.strftime("%Y-%m-%d %H:%M"),
                             **info}
        escrever_json(self.estado_path, self.estado)

    def feita(self, fase):
        return self.estado.get(fase, {}).get("concluida", False)

    def decidir(self, d):
        self.decisoes.append(d)
        print(str(d), flush=True)
        if d.severidade == "BLOQUEIO" and not self.args.forcar:
            self.encerrar(bloqueado=d)
        return d

    def encerrar(self, bloqueado=None):
        self.relatorio(bloqueado)
        if bloqueado:
            barra("PROCESSO INTERROMPIDO POR UM GATE")
            print(f"   {bloqueado.nome}: {bloqueado.decisao}")
            print(f"   ação sugerida: {bloqueado.accao}")
            print(f"\n   relatório: {self.p['relatorios'] / 'migracao.md'}")
            sys.exit(2)

    # -- fases --------------------------------------------------------------
    def fase_local(self):
        """Fases 0 a 4: tudo o que corre em CPU e não precisa de serviços."""
        barra("FASES 0-4 — INGESTÃO, PERFIL, DETETORES, GATES E FILA")
        if self.feita("local"):
            print("   já concluída (retoma); a reutilizar os ficheiros existentes")
            return
        cmd = [sys.executable, str(Path(__file__).parent / "migrar.py"),
               "--logs", self.args.logs, "--saida", str(self.p["base"]),
               "--fracao-limpa", str(self.args.fracao_limpa),
               "--percentil", str(self.args.percentil), "--canal", self.args.canal]
        if self.args.max_eventos:
            cmd += ["--max-eventos", str(self.args.max_eventos)]
        r = subprocess.run(cmd, text=True)
        if r.returncode != 0:
            sys.exit(f"[erro] fases 0-4 falharam (código {r.returncode})")
        self.marcar("local")

    def gates_do_corpus_bruto(self):
        """Lê os gates da fase 3 e converte-os em decisões com remediação."""
        barra("GATES SOBRE A RECOLHA")
        g = json.loads((self.p["base"] / "gates.json").read_text(encoding="utf-8"))

        g1 = g.get("G1_atalho", {})
        if g1.get("aplicavel"):
            acc = g1["exatidao_anfitriao"]
            if acc > 0.5:
                self.decidir(Decisao(
                    "G1 atalho de ambiente", "AVISO",
                    f"o texto identifica a máquina em {acc*100:.1f}% dos casos "
                    f"(acaso {g1['acaso_uniforme']*100:.0f}%)",
                    "prossegue: o atalho não impede treinar, mas invalida a leitura da "
                    "AUC agregada",
                    "a avaliação final usa a AUC dentro de cada máquina, não a agregada"))
            else:
                self.decidir(Decisao("G1 atalho de ambiente", "OK",
                                     f"{acc*100:.1f}% a prever a máquina", "sem atalho dominante"))

        g3 = g.get("G3_cobertura", {})
        if g3.get("aplicavel"):
            frac = g3["fracao_fallback"]
            if frac > MAX_FRACAO_FALLBACK:
                self.decidir(Decisao(
                    "G3 cobertura dos detetores", "BLOQUEIO",
                    f"{g3['em_fallback']} de {g3['anfitrioes']} máquinas sem linha de "
                    f"base suficiente ({frac*100:.0f}%)",
                    "a maioria das máquinas não tem normal aprendido; a fila de "
                    "investigação seria escolhida quase às cegas",
                    "recolher mais tempo, ou baixar --fracao-limpa se a recolha for longa"))
            elif frac > 0:
                self.decidir(Decisao(
                    "G3 cobertura dos detetores", "REMEDIADO",
                    f"{g3['em_fallback']} de {g3['anfitrioes']} máquinas sem linha de base",
                    "essas máquinas passam a usar o piso trivial como detetor",
                    "marcadas como 'fallback' na saída; os seus alertas são menos fiáveis"))
            else:
                self.decidir(Decisao("G3 cobertura dos detetores", "OK",
                                     "todas as máquinas têm detetor próprio", "prossegue"))

        g4 = g.get("G4_concordancia", {})
        if g4.get("aplicavel") and g4.get("anfitrioes_suspeitos"):
            self.decidir(Decisao(
                "G4 coerência detetor × piso trivial", "REMEDIADO",
                f"discordância em {', '.join(g4['anfitrioes_suspeitos'])}",
                "linha de base possivelmente contaminada nessas máquinas",
                "serão confirmadas pela auditoria do investigador (estrato D) antes de "
                "servirem de fonte de exemplos normais"))

    def orcamento(self):
        """Traduz o tamanho da fila em horas de GPU antes de as gastar."""
        fila = pd.read_csv(self.p["fila"] / "fila_rotulagem.csv")
        n = len(fila) if not self.args.limite else min(len(fila), self.args.limite)
        horas = n / RITMO_RCA_HORA
        barra("ORÇAMENTO DE INVESTIGAÇÃO")
        print(f"   fila completa      : {len(fila)} investigações")
        print(f"   a executar agora   : {n}")
        print(f"   estimativa         : {horas:.1f} h de GPU (a {RITMO_RCA_HORA}/h medidos)")
        for estrato, k in sorted(fila["estrato"].value_counts().items()):
            print(f"      {estrato:<20} {k}")
        if horas > self.args.max_horas:
            self.decidir(Decisao(
                "Orçamento de investigação", "BLOQUEIO",
                f"{horas:.1f} h estimadas, acima do limite de {self.args.max_horas} h",
                "a rotulagem não cabe no orçamento indicado",
                f"usar --limite para reduzir a fila, ou --max-horas para autorizar mais"))
        return n

    def fase_indexar(self):
        barra("FASE 0.5 — INDEXAÇÃO NO ÍNDICE DA EMPRESA")
        if self.feita("indexar"):
            print(f"   já concluída (índice {self.indice})")
            return
        import indexar
        meta = indexar.indexar(self.args.logs, self.indice, recriar=True)
        if meta["documentos"] == 0:
            self.decidir(Decisao("Indexação", "BLOQUEIO", "0 documentos indexados",
                                 "o investigador não teria onde correlacionar",
                                 "verificar se o Elasticsearch está acessível em :9200"))
        self.marcar("indexar", **meta)

    def fase_mcp(self):
        """Arranca um servidor MCP dedicado ao índice desta empresa."""
        barra("SERVIDOR MCP DEDICADO")
        import urllib.request
        url = f"http://localhost:{self.args.mcp_porta}/mcp"
        try:
            urllib.request.urlopen(url, timeout=3)
        except Exception as e:
            if "406" in str(e) or "405" in str(e):
                print(f"   já ativo em {url}")
                return url
        import os
        amb = dict(os.environ, MCP_PORT=str(self.args.mcp_porta),
                   ELASTICSEARCH_INDEX=self.indice)
        log = self.p["base"] / "mcp.log"
        subprocess.Popen([sys.executable, str(RAIZ / "mcp_server.py")], env=amb,
                         stdout=open(log, "w", encoding="utf-8"),
                         stderr=subprocess.STDOUT)
        print(f"   a arrancar em {url} (índice {self.indice}); registo em {log}")
        for _ in range(60):
            time.sleep(2)
            try:
                urllib.request.urlopen(url, timeout=3)
            except Exception as e:
                if "406" in str(e) or "405" in str(e):
                    print("   pronto")
                    return url
        self.decidir(Decisao("Servidor MCP", "BLOQUEIO", "não respondeu em 120 s",
                             "sem ferramentas de correlação o investigador não funciona",
                             f"ver {log}"))
        return url

    def fase_rotular(self, mcp_url, n):
        barra(f"FASE 5 — ROTULAGEM PELO INVESTIGADOR ({n} investigações)")
        cmd = [sys.executable, str(Path(__file__).parent / "rotular_rca.py"),
               "--saida", str(self.p["base"]), "--indice", self.indice,
               "--mcp-url", mcp_url]
        if self.args.limite:
            cmd += ["--limite", str(self.args.limite)]
        if self.args.forcar:
            cmd += ["--forcar-gpu"]
        r = subprocess.run(cmd, text=True)
        if r.returncode != 0:
            sys.exit(f"[erro] rotulagem interrompida (código {r.returncode}); "
                     f"voltar a correr retoma onde ficou")
        self.marcar("rotular")

    def fase_corpus(self):
        barra("FASE 6 — CORPUS")
        cmd = [sys.executable, str(Path(__file__).parent / "corpus.py"),
               "--saida", str(self.p["base"]), "--max-limpo", str(self.args.max_limpo)]
        r = subprocess.run(cmd, text=True)
        if r.returncode != 0:
            sys.exit("[erro] construção do corpus falhou")
        self.marcar("corpus")

    def gates_do_corpus(self):
        """Os gates que decidem se vale a pena treinar. É aqui que se evita o lixo."""
        barra("GATES SOBRE O CORPUS (antes de gastar GPU no treino)")
        tr = pd.read_csv(self.p["base"] / "corpus" / "treino.csv")
        n1 = int((tr["Label"] == 1).sum())
        n0 = int((tr["Label"] == 0).sum())

        if n1 < MIN_POSITIVOS or n0 < MIN_NEGATIVOS:
            self.decidir(Decisao(
                "Dimensão do corpus", "BLOQUEIO",
                f"{n0} normais e {n1} de ataque no treino",
                "abaixo do mínimo para treinar (o modelo memorizaria os poucos exemplos)",
                "correr mais fila de investigação: os estratos A e B produzem positivos, "
                "o C produz negativos do período operacional"))
        else:
            self.decidir(Decisao("Dimensão do corpus", "OK",
                                 f"{n0} normais e {n1} de ataque", "suficiente para treinar"))

        # o gate central: as duas classes DENTRO da mesma máquina
        com_ambas = [h for h, g in tr.groupby("Computer") if g["Label"].nunique() > 1]
        if not com_ambas:
            self.decidir(Decisao(
                "Duas classes por máquina", "BLOQUEIO",
                "nenhuma máquina contribui com exemplos das duas classes",
                "o modelo só poderia aprender a distinguir máquinas, não comportamentos — "
                "é a armadilha de aprendizagem por atalho, e o resultado pareceria bom",
                "investigar mais janelas nas máquinas que já deram positivos, para que "
                "delas venham também negativos"))
        else:
            self.decidir(Decisao(
                "Duas classes por máquina", "OK",
                f"{len(com_ambas)} máquina(s) com ambas as classes: {', '.join(com_ambas)}",
                "a avaliação dentro da máquina será interpretável"))
        self.com_ambas = com_ambas

        # proveniência: se os positivos vêm todos de umas máquinas e os negativos de
        # outras, o atalho está montado dentro do próprio corpus
        hosts_pos = set(tr[tr["Label"] == 1]["Computer"])
        hosts_neg = set(tr[tr["Label"] == 0]["Computer"])
        if hosts_pos and hosts_neg and not (hosts_pos & hosts_neg):
            self.decidir(Decisao(
                "Proveniência das classes", "AVISO",
                "positivos e negativos vêm de máquinas disjuntas",
                "a AUC agregada vai medir separação entre máquinas, não deteção",
                "só a AUC dentro de cada máquina será reportada como válida"))

    def fase_treinar(self):
        barra("FASE 7 — TREINO DO DETETOR")
        destino = RAIZ / "app" / "windows_dataset" / f"resultados_{self.args.empresa}"
        cmd = [sys.executable, str(Path(__file__).parent / "treinar_lora.py"),
               "--corpus", str(self.p["base"] / "corpus" / "treino.csv"),
               "--saida", str(destino), "--base", self.args.base]
        if self.args.forcar:
            cmd += ["--forcar-gpu"]
        r = subprocess.run(cmd, text=True)
        if r.returncode != 0:
            sys.exit("[erro] treino falhou")
        self.marcar("treinar", destino=str(destino))
        return destino

    def fase_avaliar(self, modelo):
        barra("FASE 8 — AVALIAÇÃO")
        cmd = [sys.executable, str(Path(__file__).parent / "avaliar.py"),
               "--saida", str(self.p["base"]),
               "--modelos", f"{self.args.empresa}={modelo}"]
        if self.args.avaliar_tudo:
            cmd += ["--avaliar-tudo"]
        subprocess.run(cmd, text=True)
        caminho = self.p["relatorios"] / "avaliacao.json"
        if not caminho.exists():
            return None
        res = json.loads(caminho.read_text(encoding="utf-8"))
        piso = res.get("piso gzip (sem treino)", {}).get("auc_verdade")
        nome = self.args.empresa
        if nome in res and res[nome].get("por_anfitriao"):
            pior = min(v["auc_verdade"] for v in res[nome]["por_anfitriao"].values())
            if piso and pior <= piso:
                self.decidir(Decisao(
                    "Critério de adoção", "AVISO",
                    f"AUC dentro da máquina {pior:.4f} contra piso trivial {piso:.4f}",
                    "o modelo não supera uma linha de compressão: não adotar ainda",
                    "aumentar o corpus (mais positivos e negativos da mesma máquina) "
                    "antes de o pôr em produção"))
            else:
                self.decidir(Decisao("Critério de adoção", "OK",
                                     f"AUC dentro da máquina {pior:.4f} acima do piso "
                                     f"{piso:.4f}", "o modelo pode ser adotado"))
        return res

    def fase_otimizar(self, mcp_url):
        """Fases 7-8 em ciclo: prova configurações, mede na seleção, e se o que falta
        forem rótulos vai buscar mais — tudo dentro do orçamento declarado."""
        barra("FASES 7-8 — PROCURA AUTOMÁTICA DA MELHOR CONFIGURAÇÃO")
        from otimizar import Otimizador

        class _Args:
            pass
        a = _Args()
        a.max_horas = max(0.5, self.args.max_horas - (time.time() - self.t0) / 3600)
        a.max_rondas = self.args.max_rondas
        a.bases = self.args.bases
        a.rotulos = self.args.rotulos
        a.max_limpo = self.args.max_limpo
        a.lote_rotulos = self.args.lote_rotulos
        a.forcar = self.args.forcar
        a.pasta_modelos = str(RAIZ / "app" / "windows_dataset")

        print(f"   orçamento para esta fase: {a.max_horas:.1f} h")
        print(f"   configurações por ronda : {len(a.bases)} inicializações × "
              f"{len(a.rotulos)} critérios de rótulo")
        melhor = Otimizador(self.p["base"], self.args.empresa, self.indice,
                            mcp_url, a).correr()
        if melhor:
            self.marcar("otimizar", vencedor=melhor["etiqueta"],
                        auc_selecao=melhor["auc_dentro"])
            return melhor["modelo"]
        self.decidir(Decisao(
            "Procura de configuração", "AVISO",
            "nenhuma configuração viável",
            "não há máquina com as duas classes ou o treino falhou",
            "correr mais fila de investigação e repetir"))
        return None

    # -- relatório ----------------------------------------------------------
    def relatorio(self, bloqueado=None):
        L = ["# Migração — relatório de execução\n",
             f"> Empresa: `{self.args.empresa}` · logs: `{self.args.logs}`",
             f"> {time.strftime('%Y-%m-%d %H:%M')} · {(time.time()-self.t0)/60:.0f} min\n"]
        if self.args.forcar:
            L.append("> ⚠️ Executado com `--forcar`: gates de bloqueio ignorados.\n")
        L.append("\n## Decisões dos gates\n")
        L.append("| Gate | Severidade | Observado | Decisão |")
        L.append("|---|---|---|---|")
        for d in self.decisoes:
            L.append(f"| {d.nome} | {d.severidade} | {d.observado} | {d.decisao} |")
        if bloqueado:
            L.append(f"\n**Interrompido em: {bloqueado.nome}**\n\n"
                     f"Ação sugerida: {bloqueado.accao}\n")
        L.append("\n## Fases concluídas\n")
        for fase, info in self.estado.items():
            L.append(f"- `{fase}` — {info.get('quando')}")
        destino = self.p["relatorios"] / "migracao.md"
        destino.write_text("\n".join(L), encoding="utf-8")
        return destino

    # -- fluxo --------------------------------------------------------------
    def correr(self):
        self.indice = f"empresa-{self.args.empresa}-logs-raw"
        print(f"\nempresa : {self.args.empresa}")
        print(f"logs    : {Path(self.args.logs).resolve()}")
        print(f"saída   : {self.p['base'].resolve()}")
        print(f"índice  : {self.indice}")

        self.fase_local()
        self.gates_do_corpus_bruto()
        n = self.orcamento()

        if self.args.so_gates:
            barra("MODO --so-gates: nada de GPU foi executado")
            print(f"   relatório: {self.relatorio()}")
            return

        self.fase_indexar()
        mcp_url = self.fase_mcp()
        self.fase_rotular(mcp_url, n)
        self.fase_corpus()
        self.gates_do_corpus()

        if self.args.sem_otimizar:
            modelo = self.fase_treinar()
            self.fase_avaliar(modelo)
        else:
            modelo = self.fase_otimizar(mcp_url)

        barra("CONCLUÍDO")
        print(f"   relatório : {self.relatorio()}")
        print(f"   modelo    : {modelo}")
        print(f"   tempo     : {(time.time()-self.t0)/60:.0f} min")


def main():
    consola_utf8()
    ap = argparse.ArgumentParser(description="Migração completa para uma empresa nova")
    ap.add_argument("--logs", required=True, help="pasta com os logs em bruto")
    ap.add_argument("--empresa", required=True,
                    help="identificador curto (usado no índice e no nome do modelo)")
    ap.add_argument("--saida", default=None, help="pasta de saída (default: saida_<empresa>)")
    ap.add_argument("--fracao-limpa", type=float, default=0.3, dest="fracao_limpa")
    ap.add_argument("--percentil", type=int, default=90)
    ap.add_argument("--canal", default="sysmon")
    ap.add_argument("--max-eventos", type=int, default=0, dest="max_eventos")
    ap.add_argument("--limite", type=int, default=0,
                    help="máximo de investigações a executar (0 = fila toda)")
    ap.add_argument("--max-horas", type=float, default=6.0, dest="max_horas",
                    help="orçamento de GPU aceitável para a rotulagem")
    ap.add_argument("--max-limpo", type=int, default=400, dest="max_limpo")
    ap.add_argument("--base", choices=["lmd", "zero"], default="lmd")
    ap.add_argument("--mcp-porta", type=int, default=9401, dest="mcp_porta")
    ap.add_argument("--avaliar-tudo", action="store_true", dest="avaliar_tudo",
                    help="avalia em todas as janelas operacionais (só com dados rotulados)")
    ap.add_argument("--sem-otimizar", action="store_true", dest="sem_otimizar",
                    help="treina uma única configuração em vez de procurar a melhor")
    ap.add_argument("--max-rondas", type=int, default=3, dest="max_rondas",
                    help="rondas da procura; cada uma pode ir buscar mais rótulos")
    ap.add_argument("--bases", nargs="+", default=["lmd", "zero"],
                    choices=["lmd", "zero"], help="inicializações a comparar")
    ap.add_argument("--rotulos", nargs="+", default=["estrito", "fraco"],
                    choices=["estrito", "fraco"], help="critérios de rótulo a comparar")
    ap.add_argument("--lote-rotulos", type=int, default=120, dest="lote_rotulos",
                    help="investigações a acrescentar quando faltam rótulos")
    ap.add_argument("--so-gates", action="store_true", dest="so_gates",
                    help="corre até aos gates e pára, sem tocar na GPU")
    ap.add_argument("--forcar", action="store_true",
                    help="ignora os bloqueios (fica registado no relatório)")
    args = ap.parse_args()
    if args.saida is None:
        args.saida = f"saida_{args.empresa}"
    Migracao(args).correr()


if __name__ == "__main__":
    main()
