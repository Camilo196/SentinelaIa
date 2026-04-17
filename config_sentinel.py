"""
SentinelAI — Configuración del Cliente
=======================================
Guarda y carga la configuración del cliente:
  - Nombre de empresa
  - Email para reportes
  - Número WhatsApp para alertas
  - Configuración de notificaciones
  - Credenciales de Twilio (WhatsApp) y SMTP (email)

El archivo config.json se crea la primera vez que arranca SentinelAI.
"""

import json
from pathlib import Path
from datetime import datetime

CONFIG_FILE = "sentinelai_config.json"

CONFIG_DEFAULT = {
    # Datos del cliente
    "empresa":          "Mi Empresa",
    "contacto":         "Administrador",
    "email_reportes":   "",          # email donde llegan reportes y alertas
    "whatsapp":         "",          # número con código país: +573001234567

    # Umbrales de notificación
    "notificar_alto":   True,        # alertas ALTA → notificar
    "notificar_critico": True,       # alertas CRÍTICA → notificar siempre
    "notificar_resumen": True,       # resumen diario

    # Cooldown entre notificaciones (evitar spam)
    "cooldown_minutos": 30,

    # Email (SMTP) — usar Gmail App Password o cualquier SMTP
    "smtp_servidor":    "smtp.gmail.com",
    "smtp_puerto":      587,
    "smtp_usuario":     "",          # tu email de envío
    "smtp_password":    "",          # App Password de Gmail (no tu contraseña normal)

    # WhatsApp via Twilio (gratuito en sandbox para pruebas)
    # Regístrate en twilio.com/try-twilio → gratis
    "twilio_sid":       "",
    "twilio_token":     "",
    "twilio_from":      "whatsapp:+14155238886",  # número sandbox de Twilio

    # Alternativa WhatsApp: CallMeBot (más simple, solo necesitas registrar tu número)
    # Instrucciones: https://www.callmebot.com/blog/free-api-whatsapp-messages/
    "callmebot_apikey": "",          # API key de CallMeBot
    "usar_callmebot":   True,        # True = CallMeBot, False = Twilio

    # Reporte PDF
    "reporte_dia":      "lunes",     # día de envío del reporte semanal
    "reporte_hora":     "08:00",     # hora de envío

    # Interno
    "_version":         "1.0",
    "_creado":          datetime.now().isoformat(),
}

SECRET_KEYS = {
    "smtp_password",
    "twilio_token",
    "callmebot_apikey",
}

CLIENT_PUBLIC_KEYS = {
    "empresa",
    "contacto",
    "email_reportes",
    "whatsapp",
    "notificar_alto",
    "notificar_critico",
    "notificar_resumen",
    "cooldown_minutos",
    "reporte_dia",
    "reporte_hora",
}


def cargar_config() -> dict:
    """Carga config desde disco. Si no existe, crea con valores por defecto."""
    ruta = Path(CONFIG_FILE)
    if not ruta.exists():
        guardar_config(CONFIG_DEFAULT)
        return dict(CONFIG_DEFAULT)
    try:
        raw = json.loads(ruta.read_text(encoding="utf-8"))
        data = _merge_config(raw)
        actualizado = any(k not in raw for k in CONFIG_DEFAULT)
        if actualizado:
            guardar_config(data)
        return data
    except Exception:
        guardar_config(CONFIG_DEFAULT)
        return dict(CONFIG_DEFAULT)


def guardar_config(cfg: dict):
    """Guarda config en disco."""
    global _cfg_cache
    data = _merge_config(cfg)
    Path(CONFIG_FILE).write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )
    _cfg_cache = dict(data)


def config_completa() -> bool:
    """Verifica si el cliente configuró email o WhatsApp."""
    cfg = cargar_config()
    tiene_email     = bool(cfg.get("smtp_usuario") and cfg.get("smtp_password") and cfg.get("email_reportes"))
    tiene_whatsapp  = bool(
        cfg.get("whatsapp")
        and (
            cfg.get("callmebot_apikey")
            or (cfg.get("twilio_sid") and cfg.get("twilio_token"))
        )
    )
    return tiene_email or tiene_whatsapp


# Instancia global
_cfg_cache: dict | None = None

def get(clave: str, default=None):
    """Acceso rápido a un valor de configuración."""
    global _cfg_cache
    if _cfg_cache is None:
        _cfg_cache = cargar_config()
    return _cfg_cache.get(clave, default)


def reload():
    """Fuerza recarga desde disco."""
    global _cfg_cache
    _cfg_cache = cargar_config()


def _merge_config(data: dict | None) -> dict:
    merged = dict(CONFIG_DEFAULT)
    if isinstance(data, dict):
        merged.update(data)
    return merged


def config_publica() -> dict:
    """
    Devuelve solo la configuracion editable por cliente/dashboard.
    """
    cfg = cargar_config()
    publica = {}
    for clave, valor in cfg.items():
        if clave in CLIENT_PUBLIC_KEYS:
            publica[clave] = valor
    return publica


def actualizar_config(payload: dict) -> dict:
    """
    Fusiona cambios enviados desde el dashboard.
    Los secretos en blanco se preservan para evitar borrados accidentales.
    """
    actual = cargar_config()

    for clave in CLIENT_PUBLIC_KEYS:
        if clave not in payload:
            continue

        valor = payload[clave]

        if isinstance(CONFIG_DEFAULT[clave], bool):
            actual[clave] = bool(valor)
        elif isinstance(CONFIG_DEFAULT[clave], int):
            try:
                actual[clave] = int(valor)
            except (TypeError, ValueError):
                continue
        elif isinstance(valor, str):
            actual[clave] = valor.strip()
        else:
            actual[clave] = valor

    guardar_config(actual)
    return actual
