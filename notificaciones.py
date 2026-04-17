"""
Sentinela - Notificaciones
==========================
Envio centralizado de alertas para clientes.

Cada empresa solo configura sus destinos de recepcion.
Las credenciales del operador viven en sentinela_operador.json.
"""

import time
import smtplib
import threading
import base64
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
from datetime import datetime
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import quote, urlencode
from urllib.error import URLError

from config_sentinel import get, cargar_config
from config_operador import get_operador, status_publico_operador

_ultimo_envio: dict[str, float] = {}
_lock = threading.Lock()


def _puede_notificar(clave: str) -> bool:
    cooldown = get("cooldown_minutos", 30) * 60
    ahora = time.time()
    with _lock:
        ultimo = _ultimo_envio.get(clave, 0)
        if ahora - ultimo >= cooldown:
            _ultimo_envio[clave] = ahora
            return True
        return False


def _enviar_whatsapp_callmebot_legacy(mensaje: str, numero_destino: str, apikey: str) -> bool:
    """
    Compatibilidad con setups locales antiguos.
    No sirve bien para un esquema multi-cliente comercial.
    """
    try:
        numero_limpio = "".join(c for c in numero_destino if c.isdigit() or c == "+")
        texto_enc = quote(mensaje)
        url = f"https://api.callmebot.com/whatsapp.php?phone={numero_limpio}&text={texto_enc}&apikey={apikey}"
        req = Request(url, headers={"User-Agent": "Sentinela/1.0"})
        with urlopen(req, timeout=15) as resp:
            respuesta = resp.read().decode("utf-8", errors="replace")
            exito = "Message queued" in respuesta or "200" in respuesta
            if exito:
                print(f"  WhatsApp legacy enviado a {numero_limpio}")
            else:
                print(f"  WhatsApp legacy error: {respuesta[:120]}")
            return exito
    except URLError as e:
        print(f"  WhatsApp legacy sin conexion: {e.reason}")
        return False
    except Exception as e:
        print(f"  WhatsApp legacy error: {e}")
        return False


def enviar_whatsapp_twilio(mensaje: str, numero_destino: str | None = None) -> bool:
    try:
        sid = get_operador("twilio_sid", "") or get("twilio_sid", "")
        token = get_operador("twilio_token", "") or get("twilio_token", "")
        from_ = get_operador("twilio_from", "whatsapp:+14155238886") or get("twilio_from", "whatsapp:+14155238886")
        destino = numero_destino or get("whatsapp", "")
        if not sid or not token or not destino:
            return False

        payload = urlencode({
            "To": f"whatsapp:{destino}",
            "From": from_,
            "Body": mensaje,
        }).encode("utf-8")
        cred = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
        req = Request(
            f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            data=payload,
            headers={
                "Authorization": f"Basic {cred}",
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "Sentinela/1.0",
            },
        )
        with urlopen(req, timeout=20) as resp:
            resp.read()

        print(f"  WhatsApp Twilio enviado a {destino}")
        return True
    except URLError as e:
        print(f"  Twilio sin conexion: {e.reason}")
        return False
    except Exception as e:
        print(f"  Twilio error: {e}")
        return False


def enviar_whatsapp(mensaje: str, forzar: bool = False) -> bool:
    """
    Envia WhatsApp al numero del cliente usando el canal del operador.
    """
    numero = get("whatsapp", "")
    if not numero:
        return False

    if not forzar and not _puede_notificar(f"wa:{numero}"):
        return False

    provider = (get_operador("wa_provider", "twilio") or "twilio").lower()
    if provider == "twilio":
        return enviar_whatsapp_twilio(mensaje, numero_destino=numero)

    apikey_legacy = get("callmebot_apikey", "")
    if apikey_legacy:
        return _enviar_whatsapp_callmebot_legacy(mensaje, numero, apikey_legacy)

    print("  WhatsApp no configurado: para vender Sentinela usa Twilio en sentinela_operador.json")
    return False


def enviar_email(asunto: str, cuerpo_html: str, adjunto_path: str = None, forzar: bool = False) -> bool:
    destinatario = get("email_reportes", "")
    smtp_user = get_operador("smtp_usuario", "") or get("smtp_usuario", "")
    smtp_pass = get_operador("smtp_password", "") or get("smtp_password", "")
    remitente_nombre = get_operador("email_remitente_nombre", "Sentinela")

    if not smtp_user or not smtp_pass or not destinatario:
        return False

    if not forzar and not _puede_notificar(f"email:{destinatario}"):
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = asunto
        msg["From"] = f"{remitente_nombre} <{smtp_user}>"
        msg["To"] = destinatario
        msg.attach(MIMEText(cuerpo_html, "html", "utf-8"))

        if adjunto_path and Path(adjunto_path).exists():
            with open(adjunto_path, "rb") as f:
                adjunto = MIMEBase("application", "octet-stream")
                adjunto.set_payload(f.read())
            encoders.encode_base64(adjunto)
            nombre_archivo = Path(adjunto_path).name
            adjunto.add_header("Content-Disposition", f"attachment; filename={nombre_archivo}")
            msg.attach(adjunto)

        servidor = get_operador("smtp_servidor", "smtp.gmail.com") or get("smtp_servidor", "smtp.gmail.com")
        puerto = get_operador("smtp_puerto", 587) or get("smtp_puerto", 587)

        with smtplib.SMTP(servidor, puerto, timeout=20) as s:
            s.starttls()
            s.login(smtp_user, smtp_pass)
            s.sendmail(smtp_user, destinatario, msg.as_string())

        print(f"  Email enviado a {destinatario}: {asunto}")
        return True
    except smtplib.SMTPAuthenticationError:
        print("  Email: credenciales incorrectas - revisa sentinela_operador.json")
        return False
    except smtplib.SMTPException as e:
        print(f"  Email SMTP error: {e}")
        return False
    except Exception as e:
        print(f"  Email error: {e}")
        return False


def canales_configurados() -> dict:
    cfg = cargar_config()
    operador = status_publico_operador()
    whatsapp = bool(cfg.get("whatsapp") and operador.get("whatsapp_configurado"))
    email = bool(cfg.get("email_reportes") and operador.get("email_configurado"))
    return {
        "whatsapp": whatsapp,
        "email": email,
        "proveedor_whatsapp": operador.get("wa_provider", "twilio").upper(),
        "operador": operador,
    }


def probar_notificaciones(canal: str = "todos") -> dict:
    ahora = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    estado = canales_configurados()
    resultado = {
        "canal": canal,
        "ok": False,
        "whatsapp": None,
        "email": None,
        "detalle": [],
    }

    if canal in ("todos", "whatsapp"):
        if estado["whatsapp"]:
            msg_wa = (
                "*Sentinela - Prueba de notificacion*\n"
                f"Hora: {ahora}\n"
                "Este mensaje confirma que el canal de WhatsApp esta operativo."
            )
            ok_wa = enviar_whatsapp(msg_wa, forzar=True)
            resultado["whatsapp"] = ok_wa
            resultado["detalle"].append(
                "WhatsApp enviado correctamente." if ok_wa
                else "WhatsApp no se pudo enviar. Revisa el numero del cliente y Twilio."
            )
        else:
            resultado["whatsapp"] = False
            resultado["detalle"].append("WhatsApp no esta listo. Falta Twilio interno o numero destino del cliente.")

    if canal in ("todos", "email"):
        if estado["email"]:
            asunto = "Sentinela - Prueba de Gmail"
            html = f"""
            <div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto">
              <div style="background:#0a0c0f;padding:20px;border-radius:10px 10px 0 0">
                <h1 style="color:#fff;font-size:18px;margin:0">Sentinela - Prueba de correo</h1>
              </div>
              <div style="background:#111318;padding:20px;border:1px solid #1e2330;border-radius:0 0 10px 10px">
                <p style="color:#c8d0e0">Hora de prueba: {ahora}</p>
                <p style="color:#c8d0e0">Si recibiste este correo, el canal centralizado de email quedo configurado correctamente.</p>
              </div>
            </div>"""
            ok_email = enviar_email(asunto, html, forzar=True)
            resultado["email"] = ok_email
            resultado["detalle"].append(
                "Email enviado correctamente." if ok_email
                else "Email no se pudo enviar. Revisa destino del cliente y SMTP interno."
            )
        else:
            resultado["email"] = False
            resultado["detalle"].append("Email no esta listo. Falta SMTP interno o correo destino del cliente.")

    intentos = [v for k, v in resultado.items() if k in ("whatsapp", "email") and v is not None]
    resultado["ok"] = bool(intentos) and all(intentos)
    return resultado


def _emoji_severidad(sev: str) -> str:
    return {"CRITICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡", "BAJA": "🟢"}.get(sev.upper(), "⚪")


def mensaje_alerta_wa(alerta: dict) -> str:
    empresa = get("empresa", "tu empresa")
    sev = (
        alerta.get("severidad", alerta.get("nivel", "ALTA"))
        .upper()
        .replace("🔴 CRÍTICO", "CRITICA")
        .replace("🟠 ALTO", "ALTA")
    )
    emoji = _emoji_severidad(sev)
    tipo = alerta.get("tipo", "Amenaza detectada")
    ip = alerta.get("ip", "—")
    hora = alerta.get("timestamp", datetime.now().strftime("%H:%M"))
    accion = alerta.get("recomendacion", "")
    return (
        f"{emoji} *Sentinela - Alerta {sev}*\n"
        f"Empresa: {empresa}\n"
        f"Hora: {hora}\n"
        f"Tipo: {tipo}\n"
        f"Origen: {ip}\n"
        f"Accion tomada: {accion}\n\n"
        f"_Revisa el dashboard para mas detalles._"
    )


def mensaje_alerta_email_html(alerta: dict) -> str:
    empresa = get("empresa", "tu empresa")
    sev = alerta.get("severidad", "ALTA").upper()
    color = {"CRITICA": "#e53935", "ALTA": "#ff8a3d", "MEDIA": "#ffd166", "BAJA": "#2dd4bf"}.get(sev, "#888")
    tipo = alerta.get("tipo", "Amenaza detectada")
    ip = alerta.get("ip", "—")
    hora = alerta.get("timestamp", datetime.now().strftime("%H:%M:%S"))
    analisis = alerta.get("analisis", "")
    accion = alerta.get("recomendacion", "")
    return f"""
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto">
      <div style="background:#101721;padding:22px 24px;border-radius:14px 14px 0 0">
        <h1 style="color:#fff;font-size:18px;margin:0">Sentinela - Alerta de seguridad</h1>
        <p style="color:#96a0b5;font-size:13px;margin:4px 0 0">{empresa}</p>
      </div>
      <div style="background:#121b27;padding:20px 24px;border-radius:0 0 14px 14px;border:1px solid #253246">
        <div style="background:{color}22;border-left:4px solid {color};padding:12px 16px;border-radius:0 8px 8px 0;margin-bottom:16px">
          <p style="color:{color};font-weight:bold;margin:0;font-size:15px">Severidad {sev}</p>
          <p style="color:#e7ebf2;margin:4px 0 0;font-size:14px">{tipo}</p>
        </div>
        <table style="width:100%;font-size:13px;color:#96a0b5;border-collapse:collapse">
          <tr><td style="padding:6px 0;color:#5f6d83">Hora</td><td style="color:#e7ebf2">{hora}</td></tr>
          <tr><td style="padding:6px 0;color:#5f6d83">Origen</td><td style="color:#62c7ff;font-family:monospace">{ip}</td></tr>
          <tr><td style="padding:6px 0;color:#5f6d83">Accion tomada</td><td style="color:#7ee787">{accion}</td></tr>
        </table>
        {f'<p style="color:#96a0b5;font-size:13px;margin-top:16px;line-height:1.6">{analisis}</p>' if analisis else ''}
        <div style="margin-top:20px;padding-top:16px;border-top:1px solid #253246;font-size:12px;color:#6c7a91">
          Sentinela · Seguridad administrada con IA
        </div>
      </div>
    </div>"""


def _es_alerta_notificable(alerta: dict) -> bool:
    """
    Filtra ruido operativo. Solo notifica cuando hay señales mas claras
    de ataque real o alta criticidad.
    """
    sev_raw = (alerta.get("severidad") or alerta.get("nivel") or "").upper()
    tipo = str(alerta.get("tipo", "")).lower()
    capa = alerta.get("capa", 0)

    if alerta.get("threat_intel") or capa in (7, 8):
        return True
    if "CRIT" in sev_raw:
        return True

    indicadores = (
        "ddos", "fuerza bruta", "sql injection", "xss", "ssrf",
        "command injection", "path traversal", "botnet", "c2",
        "escaneo web", "escaner web", "exfiltr", "malware",
        "backdoor", "ransom", "credential", "login fallido",
        "escalada", "waf", "bot "
    )
    return any(token in tipo for token in indicadores)


def notificar_alerta(alerta: dict):
    sev_raw = (alerta.get("severidad") or alerta.get("nivel") or "").upper()
    es_critica = "CRIT" in sev_raw
    es_alta = "ALTA" in sev_raw or "ALTO" in sev_raw

    if not es_critica and not es_alta:
        return
    if not _es_alerta_notificable(alerta):
        return
    if es_critica and not get("notificar_critico", True):
        return
    if es_alta and not get("notificar_alto", True):
        return

    def _enviar():
        if get("whatsapp"):
            enviar_whatsapp(mensaje_alerta_wa(alerta), forzar=es_critica)
        if get("email_reportes"):
            asunto = f"🔴 Sentinela - Alerta {sev_raw}: {alerta.get('tipo', 'Amenaza')}"
            enviar_email(asunto, mensaje_alerta_email_html(alerta), forzar=es_critica)

    threading.Thread(target=_enviar, daemon=True).start()


def notificar_resumen_diario(stats: dict):
    if not get("notificar_resumen", True):
        return
    empresa = get("empresa", "tu empresa")
    amenazas = stats.get("amenazas", 0)
    normales = stats.get("normales", 0)
    fecha = datetime.now().strftime("%d/%m/%Y")
    msg = (
        f"📊 *Sentinela - Resumen {fecha}*\n"
        f"Empresa: {empresa}\n\n"
        f"Conexiones normales: {normales:,}\n"
        f"Amenazas bloqueadas: {amenazas}\n\n"
        f"_Tu operacion sigue protegida._"
    )
    threading.Thread(target=enviar_whatsapp, args=(msg,), kwargs={"forzar": True}, daemon=True).start()
