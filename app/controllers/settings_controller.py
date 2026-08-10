"""Controller da página de Configurações: daemon on/off + edição do .env."""

from flask import jsonify, render_template, request

from app.services.daemon_manager import (
    ENV_PARAMS,
    GESTOR,
    detetar_daemons,
    gravar_env,
    ler_env,
    parar_pid,
)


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
    # ?forcar=1 só depois de o analista confirmar no aviso de conflito.
    forcar = str(request.args.get("forcar", "")).lower() in ("1", "true", "yes")
    ok, msg = GESTOR.iniciar(forcar=forcar)
    estado = GESTOR.estado()
    resposta = {"ok": ok, "mensagem": msg, "estado": estado}
    if not ok and estado.get("daemons"):
        resposta["conflito"] = True
        resposta["daemons"] = estado["daemons"]
    return jsonify(resposta), (200 if ok else 409)


def daemon_stop():
    ok, msg = GESTOR.parar()
    return jsonify({"ok": ok, "mensagem": msg, "estado": GESTOR.estado()}), (200 if ok else 409)


def daemon_stop_pid():
    """Pára um daemon específico pelo PID (inclui órfãos não geridos pela web)."""
    dados = request.get_json(silent=True) or request.form.to_dict()
    try:
        pid = int(dados.get("pid"))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "mensagem": "PID em falta ou inválido."}), 400
    ok, msg = parar_pid(pid)
    return jsonify({"ok": ok, "mensagem": msg, "estado": GESTOR.estado()}), (200 if ok else 409)


def daemon_scan():
    """Lista todos os daemons a correr, venham da web ou da consola."""
    return jsonify({"daemons": detetar_daemons(), "estado": GESTOR.estado()})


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
