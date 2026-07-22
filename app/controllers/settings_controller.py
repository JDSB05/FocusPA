"""Controller da página de Configurações: daemon on/off + edição do .env."""

from flask import jsonify, render_template, request

from app.services.daemon_manager import ENV_PARAMS, GESTOR, gravar_env, ler_env


def settings_page():
    valores = ler_env()
    categories_dict = {}
    for p in ENV_PARAMS:
        cat_name = p.get("category", "Geral")
        cat_icon = p.get("category_icon", "fa-sliders")
        if cat_name not in categories_dict:
            categories_dict[cat_name] = {
                "name": cat_name,
                "icon": cat_icon,
                "params": []
            }
        param_item = {**p, "valor": valores.get(p["key"], p["default"])}
        categories_dict[cat_name]["params"].append(param_item)

    categories = list(categories_dict.values())
    return render_template(
        "pages/settings.html",
        categories=categories,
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
