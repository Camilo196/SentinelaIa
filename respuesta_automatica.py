"""
AI Security - Modulo de Respuesta Automatica
=============================================
Modo 2: Semi-automatico — propone accion, espera confirmacion 60s
Modo 3: Automatico     — actua solo si CRITICA + confianza >= 90%

Acciones disponibles (Windows + Linux):
  - Bloquear IP en firewall
  - Desbloquear IP
  - Terminar proceso por PID o nombre
  - Agregar IP a lista negra persistente
  - Enviar notificacion al dashboard
  - Aislar host (desconectar red — solo modo 3 extremo)
"""

import subprocess
import platform
import os
import json
import time
import threading
from datetime import datetime
from pathlib import Path

ES_WINDOWS = platform.system() == "Windows"
ES_LINUX   = platform.system() == "Linux"

# Archivo de lista negra persistente
LISTA_NEGRA_FILE = "ips_bloqueadas.json"

# ─────────────────────────────────────────────────────────────────────────────
# ACCIONES CONCRETAS DEL SISTEMA
# ─────────────────────────────────────────────────────────────────────────────

class AccionesDefensa:
    """Ejecuta acciones reales de defensa en el sistema operativo."""

    def __init__(self):
        self.lista_negra: set[str] = set()
        self.acciones_log: list[dict] = []
        self._cargar_lista_negra()

    # ── Lista negra persistente ───────────────────────────────────────────────

    def _cargar_lista_negra(self):
        if Path(LISTA_NEGRA_FILE).exists():
            try:
                data = json.loads(Path(LISTA_NEGRA_FILE).read_text())
                self.lista_negra = set(data.get("ips", []))
                print(f"  🚫 Lista negra cargada: {len(self.lista_negra)} IPs bloqueadas")
            except Exception:
                pass

    def _guardar_lista_negra(self):
        Path(LISTA_NEGRA_FILE).write_text(
            json.dumps({"ips": list(self.lista_negra),
                        "actualizado": datetime.now().isoformat()}, indent=2)
        )

    def _registrar(self, accion: str, objetivo: str, exito: bool, detalle: str = ""):
        entrada = {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "accion":    accion,
            "objetivo":  objetivo,
            "exito":     exito,
            "detalle":   detalle,
        }
        self.acciones_log.append(entrada)
        if len(self.acciones_log) > 100:
            self.acciones_log.pop(0)
        estado = "✅" if exito else "❌"
        print(f"  {estado} [{accion}] {objetivo} — {detalle}")
        return entrada

    # ── Bloquear / desbloquear IP ─────────────────────────────────────────────

    def bloquear_ip(self, ip: str, motivo: str = "Amenaza detectada") -> dict:
        """Bloquea una IP en el firewall del sistema operativo."""
        if ip in self.lista_negra:
            return self._registrar("BLOQUEAR_IP", ip, True, "Ya estaba bloqueada")

        try:
            if ES_WINDOWS:
                # Regla de entrada
                cmd_in = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name=AI_Security_BLOCK_{ip}",
                    "dir=in", "action=block",
                    f"remoteip={ip}", "enable=yes",
                    f"description=Bloqueado por AI Security: {motivo}"
                ]
                # Regla de salida
                cmd_out = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name=AI_Security_BLOCK_OUT_{ip}",
                    "dir=out", "action=block",
                    f"remoteip={ip}", "enable=yes",
                ]
                r1 = subprocess.run(cmd_in,  capture_output=True, text=True, timeout=10)
                r2 = subprocess.run(cmd_out, capture_output=True, text=True, timeout=10)
                exito = r1.returncode == 0 and r2.returncode == 0
                if exito:
                    detalle = "Reglas firewall Windows creadas ✅"
                else:
                    # netsh a veces escribe errores en stdout, no stderr
                    err = (r1.stderr or r1.stdout or "").strip()
                    if "acceso" in err.lower() or "access" in err.lower() or not err:
                        detalle = "Sin permisos — ejecuta PowerShell como Administrador"
                    else:
                        detalle = err[:150]

            elif ES_LINUX:
                # iptables
                cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                exito = r.returncode == 0
                detalle = "Regla iptables creada" if exito else r.stderr.strip()
            else:
                exito, detalle = False, "SO no soportado"

            if exito:
                self.lista_negra.add(ip)
                self._guardar_lista_negra()

            return self._registrar("BLOQUEAR_IP", ip, exito, detalle)

        except subprocess.TimeoutExpired:
            return self._registrar("BLOQUEAR_IP", ip, False, "Timeout ejecutando firewall")
        except PermissionError:
            return self._registrar("BLOQUEAR_IP", ip, False,
                                   "Sin permisos — ejecuta el servidor como Administrador")
        except Exception as e:
            return self._registrar("BLOQUEAR_IP", ip, False, str(e))

    def desbloquear_ip(self, ip: str) -> dict:
        """Elimina el bloqueo de una IP."""
        try:
            if ES_WINDOWS:
                cmd_in  = ["netsh", "advfirewall", "firewall", "delete", "rule",
                           f"name=AI_Security_BLOCK_{ip}"]
                cmd_out = ["netsh", "advfirewall", "firewall", "delete", "rule",
                           f"name=AI_Security_BLOCK_OUT_{ip}"]
                subprocess.run(cmd_in,  capture_output=True, timeout=10)
                subprocess.run(cmd_out, capture_output=True, timeout=10)
                exito, detalle = True, "Reglas eliminadas"
            elif ES_LINUX:
                cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                exito = r.returncode == 0
                detalle = "Regla eliminada" if exito else r.stderr.strip()
            else:
                exito, detalle = False, "SO no soportado"

            if exito and ip in self.lista_negra:
                self.lista_negra.discard(ip)
                self._guardar_lista_negra()

            return self._registrar("DESBLOQUEAR_IP", ip, exito, detalle)
        except Exception as e:
            return self._registrar("DESBLOQUEAR_IP", ip, False, str(e))

    def desbloquear_todas(self) -> list[dict]:
        """Desbloquea todas las IPs registradas por Sentinela."""
        resultados = []
        for ip in list(self.lista_negra):
            resultados.append(self.desbloquear_ip(ip))
        return resultados

    # ── Terminar proceso ──────────────────────────────────────────────────────

    def terminar_proceso(self, pid: int = None, nombre: str = None) -> dict:
        """Termina un proceso por PID o nombre."""
        objetivo = f"PID {pid}" if pid else nombre or "?"
        try:
            import psutil
            if pid:
                proc = psutil.Process(pid)
                nombre_real = proc.name()
                proc.terminate()
                time.sleep(0.5)
                if proc.is_running():
                    proc.kill()  # SIGKILL si no respondió
                return self._registrar("TERMINAR_PROCESO", objetivo, True,
                                       f"Proceso '{nombre_real}' terminado")
            elif nombre:
                terminados = 0
                for proc in psutil.process_iter(['pid', 'name']):
                    if proc.info['name'].lower() == nombre.lower():
                        proc.terminate()
                        terminados += 1
                exito = terminados > 0
                return self._registrar("TERMINAR_PROCESO", objetivo, exito,
                                       f"{terminados} instancias terminadas")
            else:
                return self._registrar("TERMINAR_PROCESO", objetivo, False, "Sin PID ni nombre")
        except Exception as e:
            return self._registrar("TERMINAR_PROCESO", objetivo, False, str(e))

    # ── Aislar host (nuclear) ─────────────────────────────────────────────────

    def aislar_host(self) -> dict:
        """
        Desconecta todas las interfaces de red.
        SOLO para ataques críticos confirmados — extremadamente agresivo.
        """
        try:
            if ES_WINDOWS:
                # Deshabilitar todas las interfaces activas
                result = subprocess.run(
                    ["powershell", "-Command",
                     "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | Disable-NetAdapter -Confirm:$false"],
                    capture_output=True, text=True, timeout=15
                )
                exito = result.returncode == 0
                detalle = "Todas las interfaces deshabilitadas" if exito else result.stderr[:100]
            elif ES_LINUX:
                result = subprocess.run(
                    ["ip", "link", "set", "all", "down"],
                    capture_output=True, text=True, timeout=10
                )
                exito = result.returncode == 0
                detalle = "Interfaces apagadas" if exito else result.stderr[:100]
            else:
                exito, detalle = False, "SO no soportado"

            return self._registrar("AISLAR_HOST", "todas las interfaces", exito, detalle)
        except Exception as e:
            return self._registrar("AISLAR_HOST", "host", False, str(e))

    # ── Limpiar todas las reglas de AI Security ───────────────────────────────

    def limpiar_reglas(self) -> dict:
        """Elimina todas las reglas de firewall creadas por AI Security."""
        try:
            if ES_WINDOWS:
                result = subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule",
                     "name=all"],
                    capture_output=True, text=True, timeout=10
                )
                # Más específico: solo las nuestras
                for ip in list(self.lista_negra):
                    self.desbloquear_ip(ip)
                exito, detalle = True, f"{len(self.lista_negra)} reglas eliminadas"
            elif ES_LINUX:
                for ip in list(self.lista_negra):
                    subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                                   capture_output=True, timeout=5)
                exito, detalle = True, "Reglas iptables limpiadas"
            else:
                exito, detalle = False, "SO no soportado"

            return self._registrar("LIMPIAR_REGLAS", "firewall", exito, detalle)
        except Exception as e:
            return self._registrar("LIMPIAR_REGLAS", "firewall", False, str(e))


# ─────────────────────────────────────────────────────────────────────────────
# MOTOR DE RESPUESTA AUTOMATICA
# ─────────────────────────────────────────────────────────────────────────────

# Mapa de tipos de ataque → acciones a ejecutar
PLAYBOOK: dict[str, list[dict]] = {
    # Tráfico anómalo / DDoS
    "DDoS": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear IP atacante en firewall"},
        {"accion": "agregar_lista_negra", "prioridad": 2, "descripcion": "Agregar IP a lista negra persistente"},
    ],
    "Ataque de red": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear IP en firewall"},
    ],
    "Comportamiento anomalo": [
        # Categoria demasiado amplia para accionar en entornos comerciales.
    ],
    # Fuerza bruta
    "Fuerza bruta": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear IP atacante"},
        {"accion": "agregar_lista_negra", "prioridad": 2, "descripcion": "Registrar en lista negra"},
    ],
    "Escaneo de puertos": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear escáner de puertos"},
    ],
    # Malware / proceso
    "Proceso sospechoso": [
        {"accion": "terminar_proceso",   "prioridad": 1, "descripcion": "Terminar proceso malicioso"},
        {"accion": "bloquear_ip",        "prioridad": 2, "descripcion": "Bloquear IP remota asociada"},
    ],
    "Ejecutable en directorio temporal": [
        {"accion": "terminar_proceso",   "prioridad": 1, "descripcion": "Terminar proceso desde temp"},
    ],
    # Exfiltración
    "Exfiltracion de datos": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear destino de exfiltración"},
        {"accion": "terminar_proceso",   "prioridad": 2, "descripcion": "Terminar proceso exfiltrando"},
    ],
    "Exfiltración de datos": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear destino de exfiltración"},
        {"accion": "terminar_proceso",   "prioridad": 2, "descripcion": "Terminar proceso exfiltrando"},
    ],
    # Backdoor / MitM
    "Anomalia de protocolo": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear conexión anómala"},
    ],
    "Posible MitM": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear IP interceptando tráfico"},
    ],
    # Puerto peligroso expuesto
    "Puerto peligroso expuesto": [
        # No bloquea IP propia — solo notifica
    ],
    # Logs / intrusión
    "Login fallido": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear IP con múltiples fallos"},
    ],
    "Escalada de privilegios fallida": [
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear origen de escalada"},
    ],
    "Log de auditoria borrado": [
        # Acción crítica — solo modo 3
        {"accion": "bloquear_ip",        "prioridad": 1, "descripcion": "Bloquear IP sospechosa"},
    ],
}

# Fallback para tipos no listados
# Evita bloqueos automaticos sobre categorias genericas o ambiguas.
PLAYBOOK_DEFAULT = []

# Tipos que deben quedarse en observacion hasta tener evidencia mas fuerte.
TIPOS_SOLO_OBSERVACION = (
    "ataque de red",
    "comportamiento anomalo",
    "comportamiento anómalo",
    "anomalia de protocolo",
    "anomalía de protocolo",
)

TIPOS_SOLO_OBSERVACION = (
    "ataque de red",
    "comportamiento anomalo",
    "comportamiento anómalo",
    "anomalia de protocolo",
    "anomalía de protocolo",
    "actividad anomala",
    "actividad anómala",
    "trafico inusual",
    "tráfico inusual",
    "deteccion de comportamiento",
    "detección de comportamiento",
    "posible malware",
    "posible intrusion",
    "posible intrusión",
)

TIPOS_ACCIONABLES = (
    "ddos",
    "fuerza bruta",
    "escaneo de puertos",
    "exfiltr",
    "mitm",
    "proceso sospechoso",
    "ejecutable en directorio temporal",
    "login fallido",
    "escalada de privilegios",
    "log de auditoria borrado",
    "sql injection",
    "xss",
    "ssrf",
    "command injection",
    "path traversal",
    "botnet",
    "c2",
)


class MotorRespuesta:
    """
    Gestiona los modos 2 y 3 de respuesta.
    Se alimenta de los resultados de la Capa 6 (CorreladorIA).
    """

    UMBRAL_AUTO    = 90   # confianza mínima para modo 3 automático
    TIMEOUT_MODO2  = 60   # segundos para confirmar en modo 2

    def __init__(self, acciones: AccionesDefensa):
        self.acciones  = acciones
        self.pendientes: dict[str, dict] = {}  # id → propuesta pendiente
        self.historial: list[dict] = []
        self._lock = threading.Lock()
        self.callback_dashboard = None  # se setea desde servidor.py

    # ── Interfaz principal ────────────────────────────────────────────────────

    def procesar_analisis(self, resultado_ia: dict):
        """
        Recibe el JSON de la Capa 6 y decide qué hacer.
        Llamado automáticamente cuando Groq responde.
        """
        if resultado_ia.get("sin_cambios"):
            return

        severidad  = resultado_ia.get("severidad", "BAJA")
        confianza  = resultado_ia.get("confianza", 0)
        tipo       = resultado_ia.get("tipo_ataque") or ""
        iocs       = resultado_ia.get("iocs", [])
        patron     = resultado_ia.get("patron_detectado", False)

        # Sin patrón claro o baja severidad → solo notificar
        if not patron or severidad in ("BAJA", "MEDIA"):
            self._log("SOLO_NOTIFICAR", tipo, f"Severidad {severidad} — sin acción automática")
            return
        if not self._tipo_accionable(tipo):
            self._log("SOLO_OBSERVAR", tipo, "Tipo ambiguo o exploratorio — sin defensa automática")
            return

        # Extraer IPs y procesos de los IOCs
        ips      = [i for i in iocs if self._es_ip(i)]
        procesos = [i for i in iocs if not self._es_ip(i) and i]

        acciones_plan = self._construir_plan(tipo, ips, procesos, resultado_ia)

        if not acciones_plan:
            self._log("SIN_ACCIONES", tipo, "No hay acciones en el playbook para este tipo")
            return

        es_critica = severidad in ("CRITICA", "CRÍTICA")
        modo3      = es_critica and confianza >= self.UMBRAL_AUTO

        if modo3:
            # MODO 3 — Ejecutar automáticamente
            print(f"\n  🤖 [MODO 3] CRITICA + {confianza}% confianza — ejecutando respuesta automática")
            self._ejecutar_plan(acciones_plan, tipo, automatico=True)
        else:
            # MODO 2 — Proponer al usuario con cuenta regresiva
            print(f"\n  🤖 [MODO 2] {severidad} — proponiendo acciones al dashboard (60s)")
            self._proponer_plan(acciones_plan, tipo, resultado_ia, confianza)

    def confirmar_accion(self, accion_id: str) -> bool:
        """Llamado desde el dashboard cuando el usuario confirma una acción pendiente."""
        with self._lock:
            propuesta = self.pendientes.pop(accion_id, None)
        if not propuesta:
            return False
        print(f"  ✅ [MODO 2] Acción confirmada por usuario: {accion_id}")
        self._ejecutar_plan(propuesta["acciones"], propuesta["tipo"], automatico=False)
        return True

    def rechazar_accion(self, accion_id: str) -> bool:
        """Llamado desde el dashboard cuando el usuario rechaza una propuesta."""
        with self._lock:
            propuesta = self.pendientes.pop(accion_id, None)
        if propuesta:
            print(f"  ❌ [MODO 2] Acción rechazada por usuario: {accion_id}")
            self._notificar({
                "tipo_msg":   "accion_rechazada",
                "accion_id":  accion_id,
                "timestamp":  datetime.now().strftime("%H:%M:%S"),
            })
        return bool(propuesta)

    # ── Construcción del plan ─────────────────────────────────────────────────

    def _construir_plan(self, tipo: str, ips: list, procesos: list,
                         resultado_ia: dict) -> list[dict]:
        """Construye la lista de acciones concretas a ejecutar."""
        # Buscar en playbook — normalizar tipo
        tipo_norm = tipo.replace("á","a").replace("é","e").replace("ó","o").replace("ú","u")
        plantilla = None
        for clave in PLAYBOOK:
            if clave.lower() in tipo_norm.lower() or tipo_norm.lower() in clave.lower():
                plantilla = PLAYBOOK[clave]
                break
        if plantilla is None:
            plantilla = PLAYBOOK_DEFAULT

        acciones_concretas = []
        for paso in sorted(plantilla, key=lambda x: x["prioridad"]):
            ac = paso["accion"]
            if ac == "bloquear_ip":
                for ip in ips:
                    if ip and ip not in self.acciones.lista_negra:
                        acciones_concretas.append({
                            "tipo":        "bloquear_ip",
                            "ip":          ip,
                            "descripcion": paso["descripcion"],
                        })
            elif ac == "terminar_proceso":
                for proc in procesos:
                    acciones_concretas.append({
                        "tipo":        "terminar_proceso",
                        "nombre":      proc,
                        "pid":         resultado_ia.get("pid"),
                        "descripcion": paso["descripcion"],
                    })
            elif ac == "agregar_lista_negra":
                for ip in ips:
                    if ip:
                        acciones_concretas.append({
                            "tipo":        "lista_negra",
                            "ip":          ip,
                            "descripcion": "Registrar en lista negra persistente",
                        })

        return acciones_concretas

    # ── Ejecución ─────────────────────────────────────────────────────────────

    def _ejecutar_plan(self, acciones: list[dict], tipo: str, automatico: bool):
        resultados = []
        for ac in acciones:
            t = ac["tipo"]
            if t == "bloquear_ip":
                r = self.acciones.bloquear_ip(ac["ip"],
                    motivo=f"Sentinela — {tipo}")
            elif t == "terminar_proceso":
                r = self.acciones.terminar_proceso(
                    pid=ac.get("pid"), nombre=ac.get("nombre"))
            elif t == "lista_negra":
                self.acciones.lista_negra.add(ac["ip"])
                self.acciones._guardar_lista_negra()
                r = {"accion": "lista_negra", "exito": True,
                     "objetivo": ac["ip"], "detalle": "Agregada a lista negra"}
            else:
                continue
            resultados.append(r)

        entrada = {
            "timestamp":  datetime.now().strftime("%H:%M:%S"),
            "tipo":       tipo,
            "automatico": automatico,
            "acciones":   resultados,
            "exitos":     sum(1 for r in resultados if r.get("exito")),
            "total":      len(resultados),
        }
        self.historial.append(entrada)
        if len(self.historial) > 50:
            self.historial.pop(0)

        # Notificar al dashboard
        self._notificar({
            "tipo_msg":   "respuesta_ejecutada",
            "modo":       3 if automatico else 2,
            "tipo_ataque": tipo,
            "acciones":   resultados,
            "exitos":     entrada["exitos"],
            "total":      entrada["total"],
            "timestamp":  entrada["timestamp"],
        })

    # ── Modo 2: propuesta con timer ───────────────────────────────────────────

    def _proponer_plan(self, acciones: list, tipo: str,
                        resultado_ia: dict, confianza: int):
        import uuid
        accion_id = str(uuid.uuid4())[:8]

        propuesta = {
            "accion_id": accion_id,
            "tipo":      tipo,
            "acciones":  acciones,
            "confianza": confianza,
            "expira":    time.time() + self.TIMEOUT_MODO2,
        }

        with self._lock:
            self.pendientes[accion_id] = propuesta

        # Notificar dashboard
        self._notificar({
            "tipo_msg":    "accion_propuesta",
            "accion_id":   accion_id,
            "tipo_ataque": tipo,
            "confianza":   confianza,
            "acciones":    acciones,
            "timeout":     self.TIMEOUT_MODO2,
            "timestamp":   datetime.now().strftime("%H:%M:%S"),
            "analisis":    resultado_ia.get("analisis", ""),
        })

        # Timer: si no hay respuesta, la propuesta expira sin ejecutar.
        def ejecutar_si_no_responde():
            time.sleep(self.TIMEOUT_MODO2)
            with self._lock:
                if accion_id in self.pendientes:
                    self.pendientes.pop(accion_id)
                    print(f"  ⏱️  [MODO 2] Timeout — propuesta expirada sin ejecución: {accion_id}")
                    self._notificar({
                        "tipo_msg":   "accion_expirada",
                        "accion_id":  accion_id,
                        "timestamp":  datetime.now().strftime("%H:%M:%S"),
                    })

        threading.Thread(target=ejecutar_si_no_responde, daemon=True).start()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _es_ip(self, texto: str) -> bool:
        import re
        return bool(re.match(r'^\d{1,3}(\.\d{1,3}){3}$', texto or ""))

    def _tipo_accionable(self, tipo: str) -> bool:
        def _normalizar(texto: str) -> str:
            return (
                (texto or "")
                .strip()
                .lower()
                .replace("á", "a")
                .replace("é", "e")
                .replace("í", "i")
                .replace("ó", "o")
                .replace("ú", "u")
            )

        tipo_norm = _normalizar(tipo)
        if any(_normalizar(token) in tipo_norm for token in TIPOS_SOLO_OBSERVACION):
            return False
        return any(_normalizar(token) in tipo_norm for token in TIPOS_ACCIONABLES)

    def _log(self, accion: str, objetivo: str, detalle: str):
        print(f"  🛡️  [{accion}] {objetivo} — {detalle}")

    def _notificar(self, msg: dict):
        if self.callback_dashboard:
            self.callback_dashboard(msg)


# ─────────────────────────────────────────────────────────────────────────────
# INSTANCIAS GLOBALES
# ─────────────────────────────────────────────────────────────────────────────

acciones  = AccionesDefensa()
respuesta = MotorRespuesta(acciones)
