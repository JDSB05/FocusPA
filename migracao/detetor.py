"""
detetor.py — FASE 2: um detetor de uma classe por anfitrião
============================================================

O QUE FAZ
---------
Para cada máquina: ajusta um detetor só com o normal dela, calibra um limiar sem
qualquer rótulo, guarda tudo em disco e devolve uma função de pontuação.

AS ESCOLHAS, E PORQUÊ (todas medidas em 2026-07-28; tabelas no CLAUDE.md,
dados em logs/ablacao/)
------------------------------------------------------------------------------
- **Representação: n-gramas de carateres 3–5 com hashing.** Foi a melhor representação
  aprendida no cenário transferido (AUC 0,9361 ± 0,005 contra 0,9171 ± 0,010 do TF-IDF
  de palavras) e resolve por construção o problema que mata a transferência: 92,2 % do
  vocabulário de uma máquina nova nunca foi visto. Uma palavra inédita partilha
  subcadeias com palavras conhecidas, logo tem sempre representação.
- **Mais as 3 estatísticas triviais** (razão gzip, fração de eventos distintos,
  tamanho): porque sozinhas dão AUC 0,95 e seria absurdo não as dar ao detetor.
- **Detetor: IsolationForest.** A escolha do detetor pesou mais do que a representação
  (mesma representação: 0,9171 com IsolationForest, 0,4518 com OC-SVM). O LOF e o
  OC-SVM colapsaram no cenário transferido e não entram.
- **Limiar por percentil de um terço reservado do período limpo.** Nunca calibrar no
  conjunto que se vai avaliar: com 71,5 % de ataque no conjunto avaliado isso dava
  especificidade 100 % e sensibilidade 28 % — um artefacto, não um detetor.
- **Fallback explícito.** Máquina com poucas janelas limpas fica com o piso trivial
  (razão gzip) e é marcada como tal na saída. Nunca silenciosamente.

CRITÉRIO DE ACEITAÇÃO
---------------------
Se houver rótulos (só em validação), o detetor tem de bater o piso trivial. Se não
bater, o resumo di-lo em letra grande: um modelo que não bate uma linha de gzip não
está a contribuir nada.
"""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer

from comum import auc, escrever_json, matriz_estatisticas

N_FEATURES_HASH = 2 ** 15
N_COLUNAS = 2000            # colunas mais densas, para o IsolationForest ser viável
PERCENTIL_LIMIAR = 90


class DetetorAnfitriao:
    """Detetor de uma classe de UMA máquina. Ajusta, calibra, pontua, persiste."""

    def __init__(self, host):
        self.host = host
        self.tipo = "umaclasse"
        self.limiar = None
        self._hash = HashingVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                       n_features=N_FEATURES_HASH,
                                       alternate_sign=False, norm=None)

    # -- representação -----------------------------------------------------
    def _vetorizar(self, textos, ajustar=False):
        bruto = self._hash.transform(textos)
        if ajustar:
            self._tfidf = TfidfTransformer()
            X = self._tfidf.fit_transform(bruto)
            self._colunas = np.asarray(X.sum(axis=0)).ravel().argsort()[::-1][:N_COLUNAS]
        else:
            X = self._tfidf.transform(bruto)
        denso = X[:, self._colunas].toarray()
        est = matriz_estatisticas(textos)
        if ajustar:
            self._media, self._desvio = est.mean(axis=0), est.std(axis=0) + 1e-9
        return np.hstack([denso, (est - self._media) / self._desvio])

    # -- ciclo de vida -----------------------------------------------------
    def ajustar(self, textos_limpos, percentil=PERCENTIL_LIMIAR):
        """2/3 cronológicos para ajustar, 1/3 para calibrar o limiar."""
        corte = max(1, int(len(textos_limpos) * 2 / 3))
        ajuste, calibracao = textos_limpos[:corte], textos_limpos[corte:]
        X = self._vetorizar(ajuste, ajustar=True)
        self._modelo = IsolationForest(n_estimators=300, random_state=0).fit(X)
        scores_cal = self.pontuar(calibracao) if calibracao else self.pontuar(ajuste)
        self.limiar = float(np.percentile(scores_cal, percentil))
        self.meta = {
            "anfitriao": self.host, "tipo": self.tipo,
            "janelas_ajuste": len(ajuste), "janelas_calibracao": len(calibracao),
            "percentil": percentil, "limiar": self.limiar,
            "score_calibracao_mediana": float(np.median(scores_cal)),
        }
        return self

    def pontuar(self, textos):
        """Mais alto = mais anómalo."""
        if not len(textos):
            return np.array([])
        return -self._modelo.score_samples(self._vetorizar(list(textos)))

    def sinalizar(self, textos):
        s = self.pontuar(textos)
        return s, s > self.limiar


class DetetorTrivial:
    """Piso: razão de compressão gzip. Sem treino, sem vocabulário, sem GPU.

    Usado quando a máquina não tem janelas limpas suficientes. Não é um remendo: é o
    controlo que, nas medições de 2026-07-28, bateu todos os modelos do projeto
    (AUC 0,761–0,950, única estatística com direção consistente entre anfitriões).
    """

    def __init__(self, host):
        self.host, self.tipo, self.limiar = host, "trivial", None

    def ajustar(self, textos_limpos, percentil=PERCENTIL_LIMIAR):
        s = self.pontuar(textos_limpos)
        self.limiar = float(np.percentile(s, percentil)) if len(s) else 0.0
        self.meta = {"anfitriao": self.host, "tipo": self.tipo,
                     "janelas_ajuste": len(textos_limpos), "percentil": percentil,
                     "limiar": self.limiar}
        return self

    def pontuar(self, textos):
        if not len(textos):
            return np.array([])
        return matriz_estatisticas(list(textos))[:, 0]

    def sinalizar(self, textos):
        s = self.pontuar(textos)
        return s, s > self.limiar


def ajustar_todos(df, perfis, pasta_detetores, percentil=PERCENTIL_LIMIAR):
    """Um detetor por anfitrião + pontuação de todas as janelas operacionais."""
    import joblib

    detetores, resumo = {}, []
    df = df.copy()
    df["score"] = np.nan
    df["sinalizada"] = False

    for host, g in df.groupby("Computer"):
        limpo = g[g["periodo"] == "limpo"]["Content"].astype(str).tolist()
        operacional = g[g["periodo"] == "operacional"]
        apto = perfis[host]["apto_detetor_proprio"] and len(limpo) >= 6

        det = (DetetorAnfitriao(host) if apto else DetetorTrivial(host)).ajustar(
            limpo, percentil)
        detetores[host] = det

        if len(operacional):
            s, sinal = det.sinalizar(operacional["Content"].astype(str).tolist())
            df.loc[operacional.index, "score"] = s
            df.loc[operacional.index, "sinalizada"] = sinal

        pasta = pasta_detetores / host.replace(".", "_")
        pasta.mkdir(parents=True, exist_ok=True)
        try:
            joblib.dump(det, pasta / "detetor.joblib")
        except Exception as e:                     # objetos com vetorizadores grandes
            print(f"   [aviso] não foi possível persistir o detetor de {host}: {e}")
        escrever_json(pasta / "meta.json", det.meta)

        taxa = float(df.loc[operacional.index, "sinalizada"].mean()) if len(operacional) else 0.0
        linha = {"anfitriao": host, "tipo": det.tipo, "limiar": det.limiar,
                 "janelas_operacionais": len(operacional), "taxa_sinalizacao": taxa}

        # DIAGNÓSTICO SEM RÓTULOS: o detetor concorda com o piso trivial?
        # Numa empresa real não há AUC para calcular. Mas se o detetor ordenar as
        # janelas ao contrário do gzip, alguma coisa está errada — tipicamente o
        # período tido por limpo estar contaminado (o detetor aprendeu o ataque como
        # normal). É o único alarme disponível antes de haver um único rótulo.
        if len(operacional) > 20 and det.tipo == "umaclasse":
            from scipy.stats import spearmanr
            s_det = df.loc[operacional.index, "score"].values
            s_gzip = DetetorTrivial(host).pontuar(operacional["Content"].astype(str).tolist())
            rho = float(spearmanr(s_det, s_gzip).statistic)
            k = max(1, int(0.1 * len(s_det)))
            topo_det = set(np.argsort(-s_det)[:k])
            topo_gz = set(np.argsort(-s_gzip)[:k])
            linha["concordancia_spearman"] = rho
            linha["concordancia_topo10"] = len(topo_det & topo_gz) / k

        # validação opcional — só existe porque estes dados de teste têm rótulos
        if len(operacional) and operacional["Label"].nunique() > 1:
            y = operacional["Label"].values.astype(int)
            linha["n_benignas"] = int((y == 0).sum())
            linha["n_ataque"] = int((y == 1).sum())
            linha["auc_detetor"] = auc(y, df.loc[operacional.index, "score"].values)
            linha["auc_piso_gzip"] = auc(y, DetetorTrivial(host).pontuar(
                operacional["Content"].astype(str).tolist()))
            linha["bate_piso"] = bool(linha["auc_detetor"] >= linha["auc_piso_gzip"])
            # uma AUC com meia dúzia de janelas de uma das classes não significa nada
            linha["auc_fiavel"] = bool(min(linha["n_benignas"], linha["n_ataque"]) >= 20)
        resumo.append(linha)

        extra = ""
        if "concordancia_spearman" in linha:
            extra += f"  concord.piso rho={linha['concordancia_spearman']:+.2f}"
        if "auc_detetor" in linha:
            extra += (f"  AUC {linha['auc_detetor']:.4f} vs piso {linha['auc_piso_gzip']:.4f}"
                      f" ({linha['n_benignas']}b/{linha['n_ataque']}a"
                      f"{'' if linha['auc_fiavel'] else ', POUCAS AMOSTRAS'})"
                      f" {'OK' if linha['bate_piso'] else '<-- NÃO BATE O PISO'}")
        print(f"   {host:<38} {det.tipo:<10} limiar={det.limiar:>8.4f}  "
              f"sinalizadas={taxa*100:>5.1f}%{extra}")

    return df, detetores, resumo
