"""
🛡️ AI Security - Capa 4: Análisis de Logs del Sistema
Lee logs de Windows Event Viewer y Linux syslog en tiempo real.
Detecta: logins fallidos, escalada de privilegios, servicios instalados,
         cuentas creadas, accesos fuera de horario.
"""

import os
import re
import time
import platform
import subprocess
import json
from datetime import datetime, timedelta
from collections import defaultdict
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# PATRONES DE DETECCIÓN EN LOGS
# ─────────────────────────────────────────────────────────────────────────────

# Patrones regex para Linux (syslog / auth.log / journalctl)
PATRONES_LINUX = {
    'login_fallido': {
        'regex': r'(Failed password|authentication failure|Invalid user|FAILED LOGIN)',
        'score': 20, 'nivel': 'medio',
        'tipo': 'Login fallido',
        'rec':  'Revisar origen de intentos y considerar fail2ban',
    },
    'sudo_fallido': {
        'regex': r'(sudo.*FAILED|sudo.*incorrect password|pam_unix.*sudo.*failure)',
        'score': 35, 'nivel': 'alto',
        'tipo': 'Escalada de privilegios fallida',
        'rec':  'Alguien intentó usar sudo sin permisos — investigar usuario',
    },
    'cuenta_creada': {
        'regex': r'(useradd|adduser|new user|new group)',
        'score': 45, 'nivel': 'alto',
        'tipo': 'Cuenta de usuario creada',
        'rec':  'Verificar si la creación de cuenta fue autorizada',
    },
    'cuenta_root': {
        'regex': r'(su.*root|sudo.*su|switched to|session opened for user root)',
        'score': 55, 'nivel': 'alto',
        'tipo': 'Acceso a root',
        'rec':  'Verificar que el acceso root fue autorizado',
    },
    'ssh_root': {
        'regex': r'(Accepted.*root|login as.*root)',
        'score': 80, 'nivel': 'critico',
        'tipo': 'Login SSH como root',
        'rec':  '🔴 Login SSH directo como root — deshabilitar PermitRootLogin',
    },
    'servicio_nuevo': {
        'regex': r'(systemctl enable|systemctl start|service.*start|insserv)',
        'score': 30, 'nivel': 'medio',
        'tipo': 'Servicio iniciado/habilitado',
        'rec':  'Verificar si el servicio es legítimo',
    },
    'cron_modificado': {
        'regex': r'(crontab|CRON.*CMD|cron.*edited|at.*command)',
        'score': 40, 'nivel': 'alto',
        'tipo': 'Tarea programada modificada',
        'rec':  'Revisar crontab — técnica común de persistencia',
    },
    'iptables': {
        'regex': r'(iptables|nftables|ufw|firewall)',
        'score': 35, 'nivel': 'medio',
        'tipo': 'Cambio en firewall',
        'rec':  'Verificar cambios en reglas del firewall',
    },
}

# Event IDs críticos de Windows (Security Event Log)
EVENTOS_WINDOWS = {
    4625: {'tipo': 'Login fallido',             'score': 20, 'nivel': 'medio'},
    4648: {'tipo': 'Login con credenciales explícitas', 'score': 30, 'nivel': 'medio'},
    4720: {'tipo': 'Cuenta de usuario creada',  'score': 50, 'nivel': 'alto'},
    4722: {'tipo': 'Cuenta habilitada',         'score': 30, 'nivel': 'medio'},
    4724: {'tipo': 'Reseteo de contraseña',     'score': 45, 'nivel': 'alto'},
    4728: {'tipo': 'Miembro añadido a grupo privilegiado', 'score': 70, 'nivel': 'critico'},
    4732: {'tipo': 'Miembro añadido a Administrators', 'score': 85, 'nivel': 'critico'},
    4756: {'tipo': 'Añadido a grupo universal', 'score': 40, 'nivel': 'alto'},
    4776: {'tipo': 'Autenticación NTLM',        'score': 25, 'nivel': 'medio'},
    4798: {'tipo': 'Enumeración de grupos locales', 'score': 40, 'nivel': 'alto'},
    4799: {'tipo': 'Enumeración de membresía', 'score': 35, 'nivel': 'medio'},
    7045: {'tipo': 'Servicio nuevo instalado',  'score': 60, 'nivel': 'alto'},
    4698: {'tipo': 'Tarea programada creada',   'score': 55, 'nivel': 'alto'},
    4702: {'tipo': 'Tarea programada modificada','score': 50, 'nivel': 'alto'},
    1102: {'tipo': 'Log de auditoría borrado',  'score': 95, 'nivel': 'critico'},
    4657: {'tipo': 'Valor de registro modificado', 'score': 45, 'nivel': 'alto'},
    4688: {'tipo': 'Proceso nuevo creado',      'score': 15, 'nivel': 'bajo'},
    4697: {'tipo': 'Servicio instalado en sistema', 'score': 65, 'nivel': 'critico'},
}

EVENTOS_WINDOWS_AGREGABLES = {4648, 4776, 4798, 4799}
UMBRAL_RESUMEN_WINDOWS = {
    4648: 5,
    4776: 5,
    4798: 4,
    4799: 4,
}
EVENTOS_WINDOWS_IDENTIDAD_RUIDOSA = {4648, 4776, 4798, 4799}

# Comandos altamente sospechosos en PowerShell / CMD
COMANDOS_SOSPECHOSOS = [
    r'(invoke-expression|iex\s)',
    r'(downloadstring|downloadfile|webclient)',
    r'(net\s+user.*\/add|net\s+localgroup.*administrators)',
    r'(reg\s+add.*run|regsvr32|regasm)',
    r'(certutil.*encode|certutil.*decode|certutil.*urlcache)',
    r'(bitsadmin.*transfer)',
    r'(wscript|cscript).*\.vbs',
    r'(powershell.*-enc|-encodedcommand)',
    r'(mshta|rundll32.*javascript)',
    r'(sc\s+(create|config|start))',
    r'(schtasks.*\/create)',
    r'(whoami\s+\/all|net\s+user\s+\/domain)',
]

# ─────────────────────────────────────────────────────────────────────────────
# MONITOR DE LOGS
# ─────────────────────────────────────────────────────────────────────────────

class MonitorLogs:
    def __init__(self):
        self.es_windows = platform.system() == "Windows"
        self.es_linux   = platform.system() == "Linux"

        # Contadores por IP/usuario para detectar ataques de fuerza bruta
        self.fallos_por_origen: dict[str, list[float]] = defaultdict(list)
        self.UMBRAL_FUERZA_BRUTA = 5  # fallos en ventana de 60s

        # Posición de lectura de logs (para no re-leer lo ya procesado)
        self.posiciones_log: dict[str, int] = {}

        self.alertas_enviadas: set[str] = set()
        self.cooldown_resumen_windows: dict[str, float] = {}
        self.stats = {
            'lineas_analizadas': 0,
            'alertas_generadas': 0,
            'eventos_windows':   0,
        }

        # Rutas de logs Linux
        self.LOGS_LINUX = [
            '/var/log/auth.log',         # Debian/Ubuntu
            '/var/log/secure',           # RHEL/CentOS
            '/var/log/syslog',
            '/var/log/kern.log',
        ]

        # Compilar patrones regex una vez
        self.patrones_compilados = {
            nombre: {**info, 'compiled': re.compile(info['regex'], re.IGNORECASE)}
            for nombre, info in PATRONES_LINUX.items()
        }
        self.regex_comandos = [re.compile(p, re.IGNORECASE) for p in COMANDOS_SOSPECHOSOS]

    def _bucket_windows_evento(self, event_id: int, usuario: str, msg: str) -> str:
        usuario_limpio = (usuario or '—').strip()
        usuario_norm = usuario_limpio.lower()
        sistema = {
            '—', '-', 'system', 'sistema', 'local service',
            'network service', 'anonymous logon'
        }
        if (
            event_id in EVENTOS_WINDOWS_IDENTIDAD_RUIDOSA
            and (usuario_norm in sistema or usuario_limpio.endswith('$'))
        ):
            return 'Sistema'
        if event_id in EVENTOS_WINDOWS_IDENTIDAD_RUIDOSA:
            return 'Actividad de identidad'
        if 'account name:' not in msg.lower():
            return 'Sistema'
        return usuario_limpio or 'Sistema'

    # ── Linux: leer logs de texto ──────────────────────────────────────────────

    def leer_log_linux(self, ruta: str, max_lineas: int = 500) -> list[dict]:
        """Lee líneas nuevas de un log de Linux y las analiza."""
        if not os.path.exists(ruta):
            return []

        alertas = []
        try:
            with open(ruta, 'r', errors='replace') as f:
                pos_guardada = self.posiciones_log.get(ruta, 0)

                # Primera vez: ir al final para no procesar historia antigua
                if pos_guardada == 0:
                    f.seek(0, 2)
                    self.posiciones_log[ruta] = f.tell()
                    return []

                f.seek(pos_guardada)
                lineas = f.readlines()[-max_lineas:]
                self.posiciones_log[ruta] = f.tell()

            for linea in lineas:
                self.stats['lineas_analizadas'] += 1
                alerta = self._analizar_linea_linux(linea.strip())
                if alerta:
                    alertas.append(alerta)

        except (PermissionError, OSError):
            pass

        return alertas

    def _analizar_linea_linux(self, linea: str) -> dict | None:
        if not linea:
            return None

        # Extraer IP/usuario si existe
        ip_match      = re.search(r'from\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', linea)
        usuario_match = re.search(r'for\s+(\w+)\s+from|user\s+(\w+)', linea, re.IGNORECASE)
        ip      = ip_match.group(1)      if ip_match      else None
        usuario = (usuario_match.group(1) or usuario_match.group(2)) if usuario_match else None

        for nombre, patron in self.patrones_compilados.items():
            if patron['compiled'].search(linea):
                score = patron['score']
                nivel = patron['nivel']
                tipo  = patron['tipo']

                # Detectar fuerza bruta por acumulación de fallos
                if nombre == 'login_fallido' and ip:
                    ahora = time.time()
                    self.fallos_por_origen[ip].append(ahora)
                    # Limpiar fallos viejos (ventana 60s)
                    self.fallos_por_origen[ip] = [
                        t for t in self.fallos_por_origen[ip] if ahora - t < 60
                    ]
                    n_fallos = len(self.fallos_por_origen[ip])
                    if n_fallos >= self.UMBRAL_FUERZA_BRUTA:
                        score = 75
                        nivel = 'critico'
                        tipo  = f'Fuerza bruta detectada ({n_fallos} fallos/min)'

                # Evitar duplicados
                clave = f"log:{tipo}:{ip or usuario or linea[:40]}"
                if clave in self.alertas_enviadas:
                    return None
                self.alertas_enviadas.add(clave)

                return self._crear_alerta(
                    tipo=tipo, nivel=nivel, score=score,
                    origen=ip or usuario or '—',
                    detalle=linea[:200],
                    recomendacion=patron['rec'],
                )

        # Verificar comandos sospechosos
        for regex in self.regex_comandos:
            if regex.search(linea):
                clave = f"cmd:{linea[:60]}"
                if clave not in self.alertas_enviadas:
                    self.alertas_enviadas.add(clave)
                    return self._crear_alerta(
                        tipo='Comando sospechoso',
                        nivel='alto', score=65,
                        origen=usuario or '—',
                        detalle=linea[:200],
                        recomendacion='🟠 Revisar historial de comandos del usuario',
                    )
        return None

    # ── Windows: leer Event Log ────────────────────────────────────────────────

    def leer_eventos_windows(self, max_eventos: int = 50) -> list[dict]:
        """
        Lee eventos recientes del Event Log de Windows usando PowerShell.
        Solo accede a eventos de los últimos 5 minutos.
        """
        if not self.es_windows:
            return []

        alertas = []
        agregados: dict[tuple[int, str], list[dict]] = defaultdict(list)
        try:
            event_ids = ','.join(str(k) for k in EVENTOS_WINDOWS.keys())
            ps_cmd = (
                f"Get-WinEvent -FilterHashtable @{{LogName='Security';"
                f"Id={event_ids};"
                f"StartTime=(Get-Date).AddMinutes(-5)}} "
                f"-MaxEvents {max_eventos} -ErrorAction SilentlyContinue | "
                f"Select-Object Id,TimeCreated,Message | "
                f"ConvertTo-Json -Depth 2"
            )
            resultado = subprocess.run(
                ['powershell', '-NonInteractive', '-Command', ps_cmd],
                capture_output=True, text=True, timeout=10
            )
            if resultado.returncode != 0 or not resultado.stdout.strip():
                return []

            eventos = json.loads(resultado.stdout)
            if isinstance(eventos, dict):
                eventos = [eventos]

            for evento in eventos:
                event_id = int(evento.get('Id', 0))
                if event_id not in EVENTOS_WINDOWS:
                    continue

                info   = EVENTOS_WINDOWS[event_id]
                msg    = evento.get('Message', '')[:300]
                cuando = evento.get('TimeCreated', '')

                # Extraer usuario/IP del mensaje
                usuario_m = re.search(r'Account Name:\s+(\S+)', msg)
                ip_m      = re.search(r'Source Network Address:\s+(\S+)', msg)
                usuario   = usuario_m.group(1) if usuario_m else '—'
                ip        = ip_m.group(1) if ip_m else '—'

                clave = f"win:{event_id}:{usuario}:{cuando}"
                if clave in self.alertas_enviadas:
                    continue
                self.alertas_enviadas.add(clave)

                self.stats['eventos_windows'] += 1
                evento_parseado = {
                    'event_id': event_id,
                    'tipo': info['tipo'],
                    'nivel': info['nivel'],
                    'score': info['score'],
                    'usuario': usuario,
                    'ip': ip,
                    'origen': f"{usuario} / {ip}",
                    'detalle': f"Event ID {event_id}: {msg[:150]}",
                }

                if event_id in EVENTOS_WINDOWS_AGREGABLES:
                    bucket = self._bucket_windows_evento(event_id, usuario, msg)
                    evento_parseado['usuario'] = bucket
                    evento_parseado['origen'] = bucket
                    agregados[(event_id, bucket)].append(evento_parseado)
                else:
                    alertas.append(self._crear_alerta(
                        tipo=info['tipo'],
                        nivel=info['nivel'],
                        score=info['score'],
                        origen=f"{usuario} / {ip}",
                        detalle=f"Event ID {event_id}: {msg[:150]}",
                        recomendacion=self._rec_windows(event_id),
                    ))

            for (event_id, usuario), eventos_agrupados in agregados.items():
                alerta = self._crear_alerta_windows_agregada(event_id, usuario, eventos_agrupados)
                if alerta:
                    alertas.append(alerta)

        except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception):
            pass

        return alertas

    def _crear_alerta_windows_agregada(self, event_id: int, usuario: str, eventos: list[dict]) -> dict | None:
        if not eventos:
            return None

        minimo = UMBRAL_RESUMEN_WINDOWS.get(event_id, 1)
        if len(eventos) < minimo:
            return None

        ahora = time.time()
        clave = f"resumen:{event_id}:{usuario}"
        ultimo = self.cooldown_resumen_windows.get(clave, 0)
        if ahora - ultimo < 120:
            return None
        self.cooldown_resumen_windows[clave] = ahora

        info = EVENTOS_WINDOWS[event_id]
        cantidad = len(eventos)
        ips = sorted({e['ip'] for e in eventos if e['ip'] and e['ip'] != '—'})
        origen = usuario if usuario and usuario != '—' else 'Sistema'
        if ips:
            origen = f"{origen} / {', '.join(ips[:2])}"

        tipo = info['tipo']
        score = info['score']
        nivel = info['nivel']
        recomendacion = self._rec_windows(event_id)

        if event_id in EVENTOS_WINDOWS_IDENTIDAD_RUIDOSA:
            nivel = 'medio'
            if cantidad >= 10:
                tipo = f"{info['tipo']} repetido ({cantidad} eventos)"
                score = min(max(score + 10, 45), 58)
            else:
                tipo = f"{info['tipo']} agrupado ({cantidad} eventos)"
                score = min(max(score + 4, 40), 52)
            recomendacion = (
                'Validar si corresponde a una tarea administrativa, inventario o '
                'proceso del sistema antes de tratarlo como ataque.'
            )
        elif cantidad >= 8:
            tipo = f"{info['tipo']} repetido ({cantidad} eventos)"
            score = min(score + 18, 70)
            nivel = 'alto'
            recomendacion = 'Revisar si este patron corresponde a una tarea automatizada legitima o a reconocimiento interno'
        elif cantidad >= 3:
            tipo = f"{info['tipo']} agrupado ({cantidad} eventos)"
            score = min(score + 8, 55)

        detalle = (
            f"Actividad agrupada de Event ID {event_id} en los ultimos 5 minutos. "
            f"Usuario: {usuario or '—'}. Eventos: {cantidad}."
        )
        if ips:
            detalle += f" Origenes observados: {', '.join(ips[:3])}."

        return self._crear_alerta(
            tipo=tipo,
            nivel=nivel,
            score=score,
            origen=origen,
            detalle=detalle,
            recomendacion=recomendacion,
        )

    def _rec_windows(self, event_id: int) -> str:
        recs = {
            4625: '🟡 Múltiples fallos de login — revisar origen',
            4720: '🟠 Nueva cuenta creada — verificar si fue autorizado',
            4732: '🔴 Cuenta añadida a Administrators — alerta máxima',
            7045: '🟠 Nuevo servicio — revisar ruta y firma del ejecutable',
            4698: '🟠 Nueva tarea programada — técnica de persistencia común',
            1102: '🔴 CRÍTICO: Log de auditoría borrado — posible intrusión activa',
            4697: '🔴 Servicio instalado — puede ser rootkit o backdoor',
        }
        return recs.get(event_id, '🟡 Revisar en Event Viewer para más contexto')

    # ── Ciclo principal ────────────────────────────────────────────────────────

    def ciclo_analisis(self) -> list[dict]:
        """Ejecuta un ciclo completo de análisis de logs."""
        alertas = []

        if self.es_linux:
            for ruta_log in self.LOGS_LINUX:
                alertas += self.leer_log_linux(ruta_log)

        elif self.es_windows:
            alertas += self.leer_eventos_windows()

        self.stats['alertas_generadas'] += len(alertas)
        return alertas

    def _crear_alerta(self, tipo: str, nivel: str, score: int,
                       origen: str, detalle: str, recomendacion: str) -> dict:
        NIVELES = {'critico': '🔴 CRÍTICO', 'alto': '🟠 ALTO',
                   'medio': '🟡 MEDIO',    'bajo': '🟢 BAJO'}
        return {
            'capa':          4,
            'tipo':          tipo,
            'nivel':         NIVELES.get(nivel, '🟡 MEDIO'),
            'clase':         nivel if nivel in ('critico','alto','medio') else 'medio',
            'score':         min(score, 100),
            'origen':        origen,
            'detalle':       detalle,
            'recomendacion': recomendacion,
            'timestamp':     datetime.now().strftime("%H:%M:%S"),
        }


# ─────────────────────────────────────────────────────────────────────────────
# TEST STANDALONE
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  CAPA 4 — ANÁLISIS DE LOGS")
    print("=" * 60)
    monitor = MonitorLogs()
    print("\n🔍 Analizando logs (esperando eventos nuevos)...")
    print("   Presiona Ctrl+C para detener\n")
    try:
        while True:
            alertas = monitor.ciclo_analisis()
            for a in alertas:
                print(f"  {a['nivel']} | {a['tipo']} | {a['origen']}")
                print(f"  Detalle: {a['detalle'][:100]}")
                print(f"  Acción:  {a['recomendacion']}\n")
            time.sleep(10)
    except KeyboardInterrupt:
        print("\n⏹  Detenido")
        print(f"📊 Líneas analizadas: {monitor.stats['lineas_analizadas']}")
        print(f"   Alertas generadas: {monitor.stats['alertas_generadas']}")
