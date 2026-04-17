"""
Sentinela - Configuracion privada del operador
=============================================
Aqui van las credenciales internas de Sentinela para enviar
correos y mensajes a los clientes. No se exponen en el dashboard.
"""

import json
from pathlib import Path
from datetime import datetime

CONFIG_FILE = "sentinela_operador.json"

CONFIG_DEFAULT = {
    "marca": "Sentinela",
    "email_remitente_nombre": "Sentinela",
    "smtp_servidor": "smtp.gmail.com",
    "smtp_puerto": 587,
    "smtp_usuario": "",
    "smtp_password": "",
    "wa_provider": "twilio",
    "twilio_sid": "",
    "twilio_token": "",
    "twilio_from": "whatsapp:+14155238886",
    "_version": "1.0",
    "_creado": datetime.now().isoformat(),
}

SECRET_KEYS = {
    "smtp_password",
    "twilio_token",
}

PUBLIC_KEYS = {
    "marca",
    "email_remitente_nombre",
    "smtp_servidor",
    "smtp_puerto",
    "smtp_usuario",
    "smtp_password",
    "wa_provider",
    "twilio_sid",
    "twilio_token",
    "twilio_from",
}

_cfg_cache: dict | None = None


def _merge(data: dict | None) -> dict:
    merged = dict(CONFIG_DEFAULT)
    if isinstance(data, dict):
        merged.update(data)
    return merged


def cargar_config_operador() -> dict:
    ruta = Path(CONFIG_FILE)
    if not ruta.exists():
        guardar_config_operador(CONFIG_DEFAULT)
        return dict(CONFIG_DEFAULT)
    try:
        raw = json.loads(ruta.read_text(encoding="utf-8"))
        data = _merge(raw)
        if any(k not in raw for k in CONFIG_DEFAULT):
            guardar_config_operador(data)
        return data
    except Exception:
        guardar_config_operador(CONFIG_DEFAULT)
        return dict(CONFIG_DEFAULT)


def guardar_config_operador(cfg: dict):
    global _cfg_cache
    data = _merge(cfg)
    Path(CONFIG_FILE).write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    _cfg_cache = dict(data)


def get_operador(clave: str, default=None):
    global _cfg_cache
    if _cfg_cache is None:
        _cfg_cache = cargar_config_operador()
    return _cfg_cache.get(clave, default)


def status_publico_operador() -> dict:
    cfg = cargar_config_operador()
    email_ok = bool(cfg.get("smtp_usuario") and cfg.get("smtp_password"))
    whatsapp_ok = bool(
        cfg.get("wa_provider") == "twilio"
        and cfg.get("twilio_sid")
        and cfg.get("twilio_token")
        and cfg.get("twilio_from")
    )
    return {
        "marca": cfg.get("marca", "Sentinela"),
        "email_configurado": email_ok,
        "whatsapp_configurado": whatsapp_ok,
        "wa_provider": cfg.get("wa_provider", "twilio"),
        "email_remitente_nombre": cfg.get("email_remitente_nombre", "Sentinela"),
    }


def config_publica_operador() -> dict:
    cfg = cargar_config_operador()
    publica = {}
    for clave, valor in cfg.items():
        if clave not in PUBLIC_KEYS:
            continue
        if clave in SECRET_KEYS:
            publica[clave] = ""
            publica[f"{clave}_configurado"] = bool(valor)
        else:
            publica[clave] = valor
    publica.update(status_publico_operador())
    return publica


def actualizar_config_operador(payload: dict) -> dict:
    actual = cargar_config_operador()

    for clave in PUBLIC_KEYS:
        if clave not in payload:
            continue

        valor = payload[clave]

        if clave in SECRET_KEYS:
            if isinstance(valor, str) and valor.strip():
                actual[clave] = valor.strip()
            continue

        if isinstance(CONFIG_DEFAULT[clave], int):
            try:
                actual[clave] = int(valor)
            except (TypeError, ValueError):
                continue
        elif isinstance(valor, str):
            actual[clave] = valor.strip()
        else:
            actual[clave] = valor

    guardar_config_operador(actual)
    return actual
