"""Controller da página de Configurações: daemon on/off + edição do .env."""

from flask import jsonify, render_template, request

from app.services.daemon_manager import ENV_PARAMS, GESTOR, gravar_env, ler_env


def settings_page():
    valores = ler_env()
    params = []
    for p in ENV_PARAMS:
        params.append({**p, "valor": valores.get(p["key"], p["default"])})
    return render_template(
        "pages/settings.html",
        params=params,
        daemon=GESTOR.estado(),
    )


def daemon_status():
    estado = GESTOR.estado()
    estado["log_tail"] = GESTOR.tail_log()
    return jsonify(estado)


def daemon_start():
    ok, msg = GESTOR.iniciar()
    return jsonify({"ok": ok, "mensagem": msg, "estado": GESTOR.estado()}), (200 if ok else 409)


def daemon_stop():
    ok, msg = GESTOR.parar()
    return jsonify({"ok": ok, "mensagem": msg, "estado": GESTOR.estado()}), (200 if ok else 409)


def env_save():
    dados = request.get_json(silent=True) or request.form.to_dict()
    ok, msg = gravar_env(dados)
    resposta = {"ok": ok, "mensagem": msg}
    if ok:
        resposta["aviso"] = (
            "Os novos valores aplicam-se ao PRÓXIMO arranque do daemon "
            "(pára e volta a ligar o serviço para os usar)."
        )
    return jsonify(resposta), (200 if ok else 400)
