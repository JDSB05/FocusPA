"""
audit_stats.py
==============
Acumulador global de métricas de auditoria do daemon LogLLM.

Módulo puro (sem dependências de GPU/Flask/Elastic) para ser testável
isoladamente. O ``anomaly_service`` regista aqui:
  - as classificações do LogLLM por ciclo (VP/FP/VN/FN, do Auditor);
  - a duração de cada ciclo do daemon;
  - a duração e severidade de cada investigação RCA (DeepSeek/Gemma via MCP).

No Ctrl+C (KeyboardInterrupt) o daemon imprime ``resumo()`` com a precisão
média do LogLLM, tempos médios por ciclo e por investigação, etc.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field


# Severidades do relatório RCA que contam como "ataque confirmado".
# LOW = descartado como benigno. MEDIUM é contado como ataque por ser
# acionável para um analista; ajustável aqui sem tocar em mais código.
SEVERIDADES_ATAQUE = {"medium", "high", "critical"}


def _media(valores: list[float]) -> float:
    return sum(valores) / len(valores) if valores else 0.0


def _percentil(valores: list[float], p: float) -> float:
    """Percentil por posição (método do vizinho mais próximo)."""
    if not valores:
        return 0.0
    ordenados = sorted(valores)
    idx = min(len(ordenados) - 1, int(round(p * (len(ordenados) - 1))))
    return ordenados[idx]


# Rótulos da tabela "tempo por investigação" (veredicto do auditor por janela).
_ROTULOS_VEREDICTO = {
    "rca_vp": "✔ ataque confirmado",
    "rca_fn": "☠ ataque descartado",
    "rca_vn": "✓ falso alarme filtrado",
    "rca_fp": "✗ falso alarme confirmado",
    None: "· sem verdade/pendente",
}


def _fmt_s(segundos: float) -> str:
    """Formata segundos em '1h 02m 03s' / '4m 05s' / '6.3s'."""
    if segundos >= 3600:
        h, resto = divmod(int(segundos), 3600)
        m, s = divmod(resto, 60)
        return f"{h}h {m:02d}m {s:02d}s"
    if segundos >= 60:
        m, s = divmod(int(segundos), 60)
        return f"{m}m {s:02d}s"
    return f"{segundos:.1f}s"


@dataclass
class AuditoriaGlobal:
    """Acumula métricas ao longo de toda a sessão do daemon."""

    # Matriz de confusão global do LogLLM (janela = unidade de decisão)
    vp: int = 0
    fp: int = 0
    vn: int = 0
    fn: int = 0
    janelas_total: int = 0

    # Ciclos
    ciclos: int = 0
    ciclos_com_trafego: int = 0
    duracoes_ciclo: list[float] = field(default_factory=list)
    exatidao_ciclos: list[float] = field(default_factory=list)

    # Investigações RCA
    duracoes_investigacao: list[float] = field(default_factory=list)
    severidades: dict[str, int] = field(default_factory=dict)
    investigacoes_falhadas: int = 0
    # Registo por janela (window_id, duração, severidade, veredicto do
    # auditor) — alimenta a tabela "tempo por investigação" do resumo.
    investigacoes_janelas: list[dict] = field(default_factory=list)

    # Veredicto do RCA (2.º estágio) cruzado com a verdade (label das janelas).
    # O RCA "confirma ataque" quando a severidade do relatório é >= MEDIUM;
    # severidade LOW equivale a "descartado como benigno" (ver SEVERIDADES_ATAQUE).
    rca_vp: int = 0   # ataque real confirmado (>=MEDIUM)
    rca_fn: int = 0   # ataque real DESPROMOVIDO para LOW pelo RCA
    rca_vn: int = 0   # falso alarme do LogLLM corretamente filtrado (LOW)
    rca_fp: int = 0   # falso alarme do LogLLM confirmado como ataque (>=MEDIUM)
    # Confirmações com severidade LOW mas causa-raiz/violação de policy —
    # anomalias reais de baixa severidade; sem este sinal contariam (mal)
    # como despromoções.
    rca_conf_baixa_severidade: int = 0
    # attack_detected=false mas com severidade de ataque ou causa-raiz — o
    # relatório contradiz-se; sinal de problema de geração a investigar.
    rca_incoerencias: int = 0

    # --- Estratificação por classe de ataque LMD (auditoria 2026-07-09) ---
    # EoRS (Label 1): ações explícitas do atacante (mstsc, eventvwr, ...);
    # EoHT (Label 2, sem Label 1 na janela): atividade "ambiente" do período
    # de ataque (svchost/lsass rotineiros) — semanticamente indistinguível de
    # benigno dentro da janela. Auditar o RCA de forma agregada esconde que
    # quase todos os FN são EoHT-only; estas contagens separam as duas coisas.
    # 1.º estágio (LogLLM):
    vp_eors: int = 0
    fn_eors: int = 0
    vp_eoht: int = 0
    fn_eoht: int = 0
    # 2.º estágio (RCA):
    rca_vp_eors: int = 0
    rca_fn_eors: int = 0
    rca_vp_eoht: int = 0
    rca_fn_eoht: int = 0

    inicio: float = field(default_factory=time.time)

    # ------------------------------------------------------------------
    # Registo
    # ------------------------------------------------------------------

    def registar_classificacoes(
        self, vp: int = 0, fp: int = 0, vn: int = 0, fn: int = 0, n_janelas: int = 0,
        vp_eors: int = 0, fn_eors: int = 0, vp_eoht: int = 0, fn_eoht: int = 0,
    ) -> None:
        """Regista o resultado do Auditor num ciclo de inferência.

        vp_eors/fn_eors: janelas de ataque COM Label 1 (EoRS) apanhadas/perdidas;
        vp_eoht/fn_eoht: janelas de ataque só com Label 2 (EoHT ambiente).
        """
        self.vp += vp
        self.fp += fp
        self.vn += vn
        self.fn += fn
        self.vp_eors += vp_eors
        self.fn_eors += fn_eors
        self.vp_eoht += vp_eoht
        self.fn_eoht += fn_eoht
        self.janelas_total += n_janelas
        classificadas = vp + fp + vn + fn
        if classificadas > 0:
            self.exatidao_ciclos.append((vp + vn) / classificadas)

    def registar_ciclo(self, duracao: float, com_trafego: bool = False) -> None:
        self.ciclos += 1
        self.duracoes_ciclo.append(duracao)
        if com_trafego:
            self.ciclos_com_trafego += 1

    def registar_investigacao(
        self,
        duracao: float,
        severidade: str | None = None,
        sucesso: bool = True,
        window_id: str | None = None,
    ) -> None:
        self.duracoes_investigacao.append(duracao)
        if severidade:
            s = str(severidade).lower().strip()
            self.severidades[s] = self.severidades.get(s, 0) + 1
        if not sucesso:
            self.investigacoes_falhadas += 1
        self.investigacoes_janelas.append({
            "window_id": window_id or "?",
            "duracao": duracao,
            "severidade": (str(severidade).lower().strip() if severidade else "?"),
            "veredicto": None,  # preenchido por registar_veredicto_rca
        })

    def registar_veredicto_rca(
        self,
        label_real: int,
        severidade: str | None,
        tem_causa_raiz: bool | None = None,
        violacao_policy: bool | None = None,
        attack_detected: bool | None = None,
        n_label1: int | None = None,
        n_label2: int | None = None,
        window_id: str | None = None,
    ) -> dict:
        """Cruza o veredicto do RCA com a verdade absoluta da janela.

        label_real: 1 se a janela continha ataque real (labels LMD 1/2), 0 caso contrário.
        severidade: severidade final do relatório ('low'..'critical').
        tem_causa_raiz: True se o relatório identificou Paciente Zero
            (root_cause_index não-null — o prompt SOC define null = sem ataque).
        violacao_policy: True se o relatório marcou violação de policy ativa.
        attack_detected: veredicto binário EXPLÍCITO do relatório (campo
            dedicado no JSON) — quando presente, é o sinal primário.

        Hierarquia de decisão:
          1. attack_detected (o modelo declarou-se) — sinal primário;
          2. fallback (relatórios antigos/JSON incompleto): severidade
             >= MEDIUM OU causa-raiz identificada OU violação de policy.
        Uma anomalia real classificada LOW mas com attack_detected=true ou
        Paciente Zero conta como confirmação, não como despromoção.

        Returns: {"confirma": bool, "categoria": "rca_vp|rca_fn|rca_vn|rca_fp"}
        """
        sev_confirma = str(severidade or "").lower().strip() in SEVERIDADES_ATAQUE
        sinais_fallback = sev_confirma or (tem_causa_raiz is True) or (violacao_policy is True)

        if attack_detected is not None:
            confirma = attack_detected
            if attack_detected is False and sinais_fallback:
                self.rca_incoerencias += 1
        else:
            confirma = sinais_fallback

        if confirma and not sev_confirma:
            self.rca_conf_baixa_severidade += 1

        if label_real == 1:
            categoria = "rca_vp" if confirma else "rca_fn"
            # Estratificação por classe (quando as contagens estão disponíveis):
            # EoRS = tem pelo menos um evento Label 1; EoHT-only = só Label 2.
            if n_label1 is not None:
                classe = "eors" if n_label1 > 0 else "eoht"
                attr = f"rca_{'vp' if confirma else 'fn'}_{classe}"
                setattr(self, attr, getattr(self, attr) + 1)
        else:
            categoria = "rca_fp" if confirma else "rca_vn"
        setattr(self, categoria, getattr(self, categoria) + 1)

        # Anexa o veredicto ao registo por janela correspondente (o mais
        # recente sem veredicto — a investigação regista-se imediatamente antes).
        if window_id:
            for inv in reversed(self.investigacoes_janelas):
                if inv["window_id"] == window_id and inv["veredicto"] is None:
                    inv["veredicto"] = categoria
                    break

        return {"confirma": confirma, "categoria": categoria}

    # ------------------------------------------------------------------
    # Métricas derivadas
    # ------------------------------------------------------------------

    @property
    def total_classificadas(self) -> int:
        return self.vp + self.fp + self.vn + self.fn

    @property
    def precisao(self) -> float:
        """VP / (VP + FP) — das janelas marcadas como anómalas, quantas eram reais."""
        denom = self.vp + self.fp
        return self.vp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        """VP / (VP + FN) — dos ataques reais, quantos o LogLLM apanhou."""
        denom = self.vp + self.fn
        return self.vp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precisao, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def exatidao(self) -> float:
        """(VP + VN) / total — exatidão global de toda a sessão."""
        t = self.total_classificadas
        return (self.vp + self.vn) / t if t else 0.0

    @property
    def exatidao_media_por_ciclo(self) -> float:
        return _media(self.exatidao_ciclos)

    # --- 2.º estágio (RCA) e pipeline global ---

    @property
    def rca_total(self) -> int:
        return self.rca_vp + self.rca_fp + self.rca_vn + self.rca_fn

    @property
    def precisao_rca(self) -> float:
        """Das janelas que o RCA confirmou (>=MEDIUM), quantas eram ataque real."""
        denom = self.rca_vp + self.rca_fp
        return self.rca_vp / denom if denom else 0.0

    @property
    def recall_rca(self) -> float:
        """Dos ataques reais que o RCA investigou, quantos confirmou."""
        denom = self.rca_vp + self.rca_fn
        return self.rca_vp / denom if denom else 0.0

    @property
    def f1_rca(self) -> float:
        p, r = self.precisao_rca, self.recall_rca
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def exatidao_rca(self) -> float:
        """(VP + VN) / total das investigações com verdade conhecida."""
        t = self.rca_total
        return (self.rca_vp + self.rca_vn) / t if t else 0.0

    @property
    def taxa_filtragem_fp(self) -> float:
        """Dos falsos alarmes do LogLLM que chegaram ao RCA, quantos ele filtrou (LOW)."""
        denom = self.rca_vn + self.rca_fp
        return self.rca_vn / denom if denom else 0.0

    @property
    def precisao_global(self) -> float:
        """Precisão do pipeline completo: alerta final = LogLLM 'anomalous' + RCA >=MEDIUM."""
        return self.precisao_rca

    @property
    def recall_global(self) -> float:
        """Dos ataques reais vistos na sessão, quantos sobreviveram aos DOIS estágios.

        Perdas: FN do LogLLM (nunca investigados) + despromoções do RCA (rca_fn).
        """
        ataques_reais = self.vp + self.fn
        return self.rca_vp / ataques_reais if ataques_reais else 0.0

    @property
    def f1_global(self) -> float:
        p, r = self.precisao_global, self.recall_global
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def exatidao_global(self) -> float:
        """Exatidão do pipeline completo sobre TODAS as janelas classificadas.

        Corretas: ataques confirmados ponta-a-ponta (rca_vp) + janelas benignas
        limpas por qualquer dos estágios (vn do LogLLM + rca_vn do RCA).
        Investigações ainda pendentes no shutdown contam como não-resolvidas
        (penalizam), tal como o recall_global.
        """
        t = self.total_classificadas
        return (self.rca_vp + self.rca_vn + self.vn) / t if t else 0.0

    # --- Estratificação por classe de ataque (LMD: EoRS vs EoHT) ---

    @staticmethod
    def _razao(num: int, den: int) -> float:
        return num / den if den else 0.0

    @property
    def recall_rca_eors(self) -> float:
        """Dos ataques EoRS (Label 1) investigados, quantos o RCA confirmou."""
        return self._razao(self.rca_vp_eors, self.rca_vp_eors + self.rca_fn_eors)

    @property
    def recall_rca_eoht(self) -> float:
        """Das janelas EoHT-only (Label 2 ambiente) investigadas, quantas o RCA confirmou."""
        return self._razao(self.rca_vp_eoht, self.rca_vp_eoht + self.rca_fn_eoht)

    @property
    def recall_global_eors(self) -> float:
        """Pipeline completo sobre ataques ACIONÁVEIS (janelas com Label 1)."""
        return self._razao(self.rca_vp_eors, self.vp_eors + self.fn_eors)

    @property
    def recall_global_eoht(self) -> float:
        """Pipeline completo sobre janelas de ambiente de ataque (só Label 2)."""
        return self._razao(self.rca_vp_eoht, self.vp_eoht + self.fn_eoht)

    # ------------------------------------------------------------------
    # Resumo final
    # ------------------------------------------------------------------

    @staticmethod
    def _bloco_metricas(precisao: float, recall: float, f1: float, exatidao: float) -> list[str]:
        """Bloco alinhado com as 4 métricas de classificação lado a lado."""
        return [
            f"   {'Precisão':>10}  {'Recall':>8}  {'F1-Score':>9}  {'Exatidão':>9}",
            f"   {precisao * 100:9.2f}%  {recall * 100:7.2f}%  {f1 * 100:8.2f}%  {exatidao * 100:8.2f}%",
        ]

    def _tabela_investigacoes(self) -> list[str]:
        """Tabela 'tempo por investigação' (uma linha por janela investigada).

        Sessões longas: mostra as 15 mais lentas (a lista completa fica sempre
        no flight recorder metrics/rca_debug/*.jsonl).
        """
        invs = self.investigacoes_janelas
        if not invs:
            return []

        linhas = [
            "",
            "   Tempo por investigação (janela | duração | severidade | veredicto):",
        ]
        mostrar, nota = invs, None
        if len(invs) > 30:
            mostrar = sorted(invs, key=lambda i: i["duracao"], reverse=True)[:15]
            nota = (
                f"     … 15 mais lentas de {len(invs)} "
                f"(lista completa em metrics/rca_debug/*.jsonl)"
            )
        for inv in mostrar:
            wid = str(inv["window_id"])
            if len(wid) > 46:
                wid = wid[:43] + "…"
            linhas.append(
                f"     {wid:<46} {_fmt_s(inv['duracao']):>7}  "
                f"{str(inv['severidade']).upper():<8}  "
                f"{_ROTULOS_VEREDICTO.get(inv['veredicto'], '?')}"
            )
        if nota:
            linhas.append(nota)
        return linhas

    def resumo(self) -> str:
        uptime = time.time() - self.inicio
        dc = self.duracoes_ciclo
        di = self.duracoes_investigacao

        sep = "=" * 70
        sec = "-" * 70

        linhas = [
            sep,
            " RESUMO DA SESSÃO — AUDITOR LogLLM",
            sep,
            f" Uptime: {_fmt_s(uptime)} | Ciclos: {self.ciclos} "
            f"({self.ciclos_com_trafego} com tráfego) | Janelas avaliadas: {self.janelas_total}",
            "",
            sec,
            " [1] DETEÇÃO — LogLLM (1.º estágio)",
            sec,
            f"   VP: {self.vp:4d}   FP: {self.fp:4d}   VN: {self.vn:4d}   FN: {self.fn:4d}",
            "",
            *self._bloco_metricas(self.precisao, self.recall, self.f1, self.exatidao),
            f"   Exatidão média por ciclo: {self.exatidao_media_por_ciclo * 100:.2f}%",
            "",
            f"   Tempos por ciclo: médio {_fmt_s(_media(dc))} | mín {_fmt_s(min(dc) if dc else 0)} "
            f"| máx {_fmt_s(max(dc) if dc else 0)} | total ativo {_fmt_s(sum(dc))}",
            "",
            sec,
            " [2] INVESTIGAÇÕES RCA — LLM via MCP (2.º estágio)",
            sec,
            f"   Total: {len(di)}"
            + (f" ({self.investigacoes_falhadas} com fallback/erro)" if self.investigacoes_falhadas else ""),
        ]
        if di:
            linhas.append(
                f"   Tempos: médio {_fmt_s(_media(di))} | mediana {_fmt_s(_percentil(di, 0.5))} "
                f"| p90 {_fmt_s(_percentil(di, 0.9))} | mín {_fmt_s(min(di))} "
                f"| máx {_fmt_s(max(di))} | total {_fmt_s(sum(di))}"
            )
        if self.severidades:
            ordem = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            sev = " | ".join(
                f"{k.upper()}: {v}"
                for k, v in sorted(self.severidades.items(), key=lambda kv: ordem.get(kv[0], 9))
            )
            linhas.append(f"   Severidades: {sev}")

        linhas += self._tabela_investigacoes()

        if self.rca_total > 0:
            linhas += [
                "",
                "   Veredicto vs verdade — VP: ataque confirmado | FN: ataque descartado",
                "                          VN: falso alarme filtrado | FP: falso alarme confirmado",
                "     (sinal primário: 'attack_detected'; fallback: sev ≥ MEDIUM / causa-raiz / policy)",
                f"   VP: {self.rca_vp:4d}   FN: {self.rca_fn:4d}"
                + ("  ☠️" if self.rca_fn else "")
                + f"   VN: {self.rca_vn:4d}   FP: {self.rca_fp:4d}",
                "",
                *self._bloco_metricas(self.precisao_rca, self.recall_rca, self.f1_rca, self.exatidao_rca),
                (
                    f"   Filtragem de FPs do LogLLM: {self.taxa_filtragem_fp * 100:.2f}%   "
                    f"(falsos alarmes travados no 2.º estágio)"
                    if (self.rca_vn + self.rca_fp) > 0
                    else "   Filtragem de FPs do LogLLM: n/a   (nenhum falso alarme chegou ao 2.º estágio)"
                ),
            ]
            if self.rca_conf_baixa_severidade:
                linhas.append(
                    f"   Confirmados com severidade LOW (via causa-raiz/policy): {self.rca_conf_baixa_severidade}"
                )
            if self.rca_incoerencias:
                linhas.append(
                    f"   ⚠️  Relatórios incoerentes (attack_detected=false com sinais de ataque): {self.rca_incoerencias}"
                )
            linhas += [
                "",
                sec,
                " [3] PIPELINE GLOBAL — LogLLM → RCA (alerta = anómalo no 1.º E confirmado no 2.º)",
                sec,
                *self._bloco_metricas(
                    self.precisao_global, self.recall_global, self.f1_global, self.exatidao_global
                ),
            ]
            # Estratificação por classe de ataque (só quando há dados por classe)
            if (self.rca_vp_eors + self.rca_fn_eors + self.rca_vp_eoht + self.rca_fn_eoht) > 0:
                linhas += [
                    "",
                    "   Estratificação por classe de ataque (LMD):",
                    "     EoRS = janelas com Label 1 (ações do atacante, acionáveis)",
                    "     EoHT = janelas só com Label 2 (atividade ambiente do período de ataque)",
                    f"     EoRS: RCA {self.rca_vp_eors}/{self.rca_vp_eors + self.rca_fn_eors} "
                    f"= {self.recall_rca_eors * 100:6.2f}%   | pipeline {self.recall_global_eors * 100:6.2f}%",
                    f"     EoHT: RCA {self.rca_vp_eoht}/{self.rca_vp_eoht + self.rca_fn_eoht} "
                    f"= {self.recall_rca_eoht * 100:6.2f}%   | pipeline {self.recall_global_eoht * 100:6.2f}%",
                ]
        if self.fn:
            linhas.append("")
            linhas.append(f"   ☠️  ATENÇÃO: {self.fn} ataque(s) real(is) NÃO detetado(s) pelo LogLLM (FN).")
        linhas.append(sep)
        return "\n".join(linhas)


# EOF
