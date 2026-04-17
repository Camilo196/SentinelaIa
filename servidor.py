"""
🛡️ AI Security - Servidor WebSocket v2.0
Integra el detector de IA real (Isolation Forest) con el dashboard.
Ejecutar: python servidor.py
"""

import asyncio
import websockets
import json
import threading
import time
import psutil
import socket
from datetime import datetime
from collections import defaultdict

# ── Importar detector de IA ──────────────────────────────────────────────────
from detector import obtener_detector, clasificar_tipo_ataque, obtener_recomendacion, nivel_a_clase

# ── Importar capas 2-5 ───────────────────────────────────────────────────────
from capa2_procesos   import MonitorProcesos
from capa3_integridad import MonitorIntegridad
from capa4_logs       import MonitorLogs
from capa5_superficie import EscanerSuperficie
from capa6_ia            import correlador as correlador_ia
from respuesta_automatica  import respuesta as motor_respuesta, acciones as motor_acciones
from capa7_threat_intel    import threat_intel
from capa8_bot_waf         import detector_bot_waf
from notificaciones        import notificar_alerta, notificar_resumen_diario, probar_notificaciones
from config_sentinel       import config_publica, actualizar_config
from config_operador       import status_publico_operador, config_publica_operador, actualizar_config_operador
from feedback_alertas      import (
    decision_para_alerta,
    esta_suprimida,
    fingerprint_alerta,
    registrar_feedback,
)
from reporte_pdf           import (ciclo_reporte_semanal, registrar_alerta_historial,
                                    actualizar_stats_historial, generar_reporte_pdf)

# ── Intentar importar scapy ──────────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP
    SCAPY_DISPONIBLE = True
except Exception:
    SCAPY_DISPONIBLE = False

# ─────────────────────────────────────────────────────────────────────────────
# DETECTOR DE RED — ahora usa el modelo de IA real
# ─────────────────────────────────────────────────────────────────────────────

class MonitorRed:
    """
    Acumula tráfico por IP durante una ventana de observación y solo
    evalúa con el modelo de IA cuando hay suficientes datos reales.
    Esto evita falsos positivos por conexiones únicas con bytes estimados.
    """

    def __init__(self):
        self.detector_ia = obtener_detector()

        # Acumuladores por IP
        self.bytes_env     = defaultdict(int)
        self.bytes_rec     = defaultdict(int)
        self.paquetes      = defaultdict(int)
        self.puertos       = defaultdict(set)
        self.intentos      = defaultdict(int)
        self.primera_vista: dict[str, float] = {}

        # Cuántas veces se ha visto esta IP en la ventana actual
        self.veces_visto   = defaultdict(int)

        # Control de alertas duplicadas
        self.alertas_enviadas: dict[str, float] = {}
        self.DUPLICADO_TTL = 300   # 5 min antes de re-alertar la misma IP+tipo

        self.ips_bloqueadas: set[str] = set()

        # ── Umbrales mínimos para evaluar con IA ────────────────────────────
        # Con psutil solo tenemos 1 conexión activa por iteración — necesitamos
        # acumular al menos N observaciones antes de evaluar para tener contexto
        self.MIN_OBSERVACIONES = 6

        # ── Lista blanca ampliada ────────────────────────────────────────────
        # Prefijos de IPs que NUNCA se alertan (CDNs, DNS, servicios conocidos)
        self.PREFIJOS_BLANCOS = (
            # Red local — nunca alertar
            '192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.',
            '169.254.', '127.', '0.',
            # Google / YouTube / Gmail
            '142.250.', '142.251.', '172.217.', '172.253.', '216.239.',
            '216.58.',  '74.125.',  '64.233.',  '66.249.',
            '209.85.',  '173.194.',
            # Cloudflare (DNS + CDN)
            '1.1.1.1',  '1.0.0.1',
            '104.16.',  '104.17.',  '104.18.',  '104.19.',
            '104.20.',  '104.21.',  '104.22.',  '104.23.',
            '104.24.',  '104.25.',  '104.26.',  '104.27.',
            '104.28.',  '104.29.',  '104.30.',  '104.31.',
            '162.158.', '162.159.', '162.160.',
            '172.64.',  '172.65.',  '172.66.',  '172.67.',
            '172.68.',  '172.69.',  '172.70.',
            # Microsoft / Azure / Windows Update / Office365
            '13.107.',  '20.190.',  '40.76.',   '52.109.',
            '52.113.',  '23.79.',   '13.89.',   '52.114.',
            '40.96.',   '40.101.',  '40.104.',  '52.96.',
            '13.64.',   '13.65.',   '13.66.',
            # Azure ampliado (40.79.*, 20.42.*, 20.189.*, etc.)
            '40.79.',   '40.80.',   '40.112.',  '40.113.',
            '40.114.',  '40.115.',  '40.117.',  '40.118.',
            '20.42.',   '20.43.',   '20.44.',   '20.45.',
            '20.46.',   '20.47.',   '20.48.',   '20.49.',
            '20.50.',   '20.51.',   '20.52.',   '20.53.',
            '20.54.',   '20.55.',   '20.56.',   '20.57.',
            '20.58.',   '20.59.',   '20.60.',   '20.61.',
            '20.62.',   '20.63.',   '20.64.',   '20.65.',
            '20.100.',  '20.150.',  '20.184.',  '20.185.',
            '20.186.',  '20.187.',  '20.188.',  '20.189.',
            '20.191.',  '20.192.',  '20.193.',  '20.194.',
            '20.195.',  '20.196.',  '20.197.',  '20.198.',
            '20.199.',  '20.200.',  '20.201.',  '20.202.',
            '20.203.',  '20.204.',  '20.205.',  '20.206.',
            '20.207.',  '20.208.',  '20.209.',  '20.210.',
            '20.211.',  '20.212.',  '20.213.',  '20.214.',
            '20.215.',  '20.216.',  '20.217.',  '20.218.',
            '20.219.',  '20.220.',  '20.221.',  '20.222.',
            '20.223.',  '20.224.',  '20.225.',  '20.226.',
            '20.227.',  '20.228.',  '20.229.',  '20.230.',
            '20.231.',  '20.232.',  '20.233.',  '20.234.',
            '20.235.',  '20.236.',  '20.237.',  '20.238.',
            '20.239.',  '20.240.',  '20.241.',  '20.242.',
            '20.243.',  '20.244.',  '20.245.',  '20.246.',
            '20.247.',  '20.248.',  '20.249.',  '20.250.',
            '20.251.',  '20.252.',  '20.253.',  '20.254.',
            '52.224.',  '52.225.',  '52.226.',  '52.227.',
            '52.228.',  '52.229.',  '52.230.',  '52.231.',
            '52.232.',  '52.233.',  '52.234.',  '52.235.',
            '52.236.',  '52.237.',  '52.238.',  '52.239.',
            '52.240.',  '52.241.',  '52.242.',  '52.243.',
            '52.244.',  '52.245.',  '52.246.',  '52.247.',
            '104.208.', '104.209.', '104.210.', '104.211.',
            '104.46.',  '104.47.',  '104.48.',  '104.49.',
            '104.50.',  '104.51.',  '104.52.',  '104.53.',
            '137.116.', '137.117.', '138.91.',  '157.55.',
            '157.56.',  '168.61.',  '168.62.',  '168.63.',
            # Vietnam ISP (Viettel, VNPT, FPT) — aparece en tráfico normal de CDNs
            '116.102.', '116.103.', '116.104.', '116.105.',
            '116.96.',  '116.97.',  '116.98.',  '116.99.',
            '113.160.', '113.161.', '113.162.', '113.163.',
            '118.68.',  '118.69.',  '118.70.',  '118.71.',
            '103.200.', '103.201.', '103.202.', '103.203.',
            # Amazon AWS / CloudFront
            '54.230.',  '52.84.',   '54.239.',  '54.182.',
            '54.192.',  '13.224.',  '13.225.',  '13.226.',
            '18.97.',   '18.160.',  '18.244.',
            # Akamai CDN
            '23.0.',    '23.1.',    '23.2.',    '23.3.',
            '23.4.',    '23.5.',    '23.6.',    '23.7.',
            '23.8.',    '96.6.',    '96.7.',
            # Meta / Facebook / Instagram
            '157.240.', '31.13.',   '179.60.',  '185.89.',
            # Apple
            '17.0.',    '17.1.',    '17.2.',    '17.3.',
            '17.4.',    '17.5.',    '17.6.',
            # Fastly CDN
            '151.101.',
            # ISPs Colombia — Claro / ETB / Movistar / Tigo
            '181.48.',  '181.49.',  '181.50.',  '181.51.',
            '190.24.',  '190.25.',  '190.26.',  '190.27.',
            '163.70.',  '181.78.',  '181.143.',
            # Azure ampliado (40.79.*, 20.42.*, etc. — rangos que aparecen)
            '40.79.',   '40.80.',   '40.112.',  '40.113.',
            '20.42.',   '20.43.',   '20.44.',   '20.45.',
            '20.46.',   '20.47.',   '20.48.',   '20.49.',
            '20.50.',   '20.51.',   '20.52.',   '20.53.',
            '20.54.',   '20.55.',   '20.56.',   '20.57.',
            '20.58.',   '20.59.',   '20.60.',   '20.61.',
            '20.62.',   '20.63.',   '20.100.',  '20.150.',
            '20.184.',  '20.185.',  '20.186.',  '20.187.',
            '20.188.',  '20.189.',  '20.191.',  '20.192.',
            '20.193.',  '20.194.',  '20.195.',  '20.196.',
            '20.197.',  '20.198.',  '20.199.',  '20.200.',
            '20.201.',  '20.202.',  '20.203.',  '20.204.',
            '20.205.',  '20.206.',  '20.207.',  '20.208.',
            '20.209.',  '20.210.',  '20.211.',  '20.212.',
            '20.213.',  '20.214.',  '20.215.',  '20.216.',
            '52.224.',  '52.225.',  '52.226.',  '52.227.',
            '52.228.',  '52.229.',  '52.230.',  '52.231.',
            '104.208.', '104.209.', '104.210.', '104.211.',
            '104.46.',  '104.47.',  '104.48.',  '104.49.',
            '104.50.',  '104.51.',  '104.52.',  '104.53.',
            '137.116.', '137.117.', '138.91.',  '168.61.',
            '168.62.',  '168.63.',  '157.55.',  '157.56.',
            # Vietnam ISP (Viettel/VNPT/FPT — tráfico normal de CDNs globales)
            '116.102.', '116.103.', '116.104.', '116.105.',
            '116.96.',  '116.97.',  '116.98.',  '116.99.',
            '113.160.', '113.161.', '113.162.', '113.163.',
            '118.68.',  '118.69.',  '118.70.',  '118.71.',
            '103.200.', '103.201.', '103.202.', '103.203.',
        )

        # IPs exactas en lista blanca (además de los prefijos)
        self.IPS_BLANCAS = {
            '8.8.8.8', '8.8.4.4',   # Google DNS
            '1.1.1.1', '1.0.0.1',   # Cloudflare DNS
            '208.67.222.222',        # OpenDNS
        }

        # Puertos sensibles para incrementar peso de intentos
        self.PUERTOS_SENSIBLES = {22, 3389, 21, 23, 445, 1433, 3306, 5900, 5985, 5986}

        # Puertos que en tráfico normal se ven mucho — bajar su peso
        self.PUERTOS_NORMALES = {80, 443, 8080, 8443, 53, 123, 993, 995, 587, 465}

    def es_ip_local(self, ip: str) -> bool:
        """Detecta IPs privadas / loopback / link-local"""
        return ip.startswith(('127.', '0.', '::1', '169.254.',
                               '192.168.', '10.', '172.16.', '172.17.',
                               '172.18.', '172.19.', '172.2', '172.3.'))

    def en_lista_blanca(self, ip: str) -> bool:
        if ip in self.IPS_BLANCAS:
            return True
        return any(ip.startswith(p) for p in self.PREFIJOS_BLANCOS)

    def registrar_conexion(self, ip: str, puerto: int | None,
                           bytes_env: int = 0, bytes_rec: int = 0) -> dict | None:
        """
        Registra una conexión activa. Solo evalúa con la IA después de
        MIN_OBSERVACIONES observaciones acumuladas para esa IP.
        Retorna un dict de amenaza o None.
        """
        if ip in self.ips_bloqueadas:
            return None
        if self.es_ip_local(ip) or self.en_lista_blanca(ip):
            return None

        now = time.time()
        if ip not in self.primera_vista:
            self.primera_vista[ip] = now

        self.veces_visto[ip]  += 1
        self.paquetes[ip]     += 1

        if bytes_env > 0:
            self.bytes_env[ip] += bytes_env
        if bytes_rec > 0:
            self.bytes_rec[ip] += bytes_rec

        if puerto:
            self.puertos[ip].add(puerto)
            if puerto in self.PUERTOS_SENSIBLES:
                self.intentos[ip] += 3
            elif puerto not in self.PUERTOS_NORMALES:
                self.intentos[ip] += 1
            # Los puertos normales (80/443) no suman intentos

        # No evaluar hasta tener suficientes observaciones
        if self.veces_visto[ip] < self.MIN_OBSERVACIONES:
            return None

        duracion = max(0.1, now - self.primera_vista[ip])

        # Usar bytes reales si los hay, o estimar desde paquetes
        b_env = self.bytes_env[ip] if self.bytes_env[ip] > 0 else self.paquetes[ip] * 512
        b_rec = self.bytes_rec[ip] if self.bytes_rec[ip] > 0 else self.paquetes[ip] * 300

        datos = {
            'bytes_enviados':    b_env,
            'bytes_recibidos':   b_rec,
            'duracion_seg':      round(duracion, 3),
            'num_paquetes':      self.paquetes[ip],
            'puerto_destino':    puerto or 443,
            'intentos_conexion': self.intentos[ip],
        }

        resultado = self.detector_ia.analizar_conexion_individual(datos)
        if resultado is None or not resultado['es_ataque']:
            return None

        # Umbral mínimo de score para evitar alertas débiles
        if resultado['score'] < 72:
            return None

        if resultado.get('tipo') == 'Comportamiento anómalo':
            puertos_raros = [p for p in self.puertos[ip] if p not in self.PUERTOS_NORMALES]
            solo_puertos_normales = bool(self.puertos[ip]) and all(
                p in self.PUERTOS_NORMALES for p in self.puertos[ip]
            )
            toca_puerto_sensible = any(p in self.PUERTOS_SENSIBLES for p in self.puertos[ip])
            if (
                solo_puertos_normales
                and resultado['score'] < 82
            ):
                return None
            if (
                resultado['score'] < 78
                and len(puertos_raros) < 3
                and self.intentos[ip] < 8
                and self.veces_visto[ip] < 12
                and not toca_puerto_sensible
            ):
                return None

        # Evitar duplicados
        clave = f"{ip}:{resultado['tipo']}"
        ultimo = self.alertas_enviadas.get(clave, 0)
        if now - ultimo < self.DUPLICADO_TTL:
            return None
        self.alertas_enviadas[clave] = now

        return {**resultado, 'ip': ip, 'detalles': datos}

    def bloquear_ip(self, ip: str):
        self.ips_bloqueadas.add(ip)

    def resetear_conteos(self):
        """Hilo: resetea acumuladores cada 90 s."""
        while True:
            time.sleep(90)
            self.bytes_env.clear()
            self.bytes_rec.clear()
            self.paquetes.clear()
            self.puertos.clear()
            self.intentos.clear()
            self.primera_vista.clear()
            self.veces_visto.clear()
            now = time.time()
            self.alertas_enviadas = {
                k: v for k, v in self.alertas_enviadas.items()
                if now - v < self.DUPLICADO_TTL
            }


# ─────────────────────────────────────────────────────────────────────────────
# WEBSOCKET
# ─────────────────────────────────────────────────────────────────────────────

clientes: set = set()
monitor  = MonitorRed()
stats    = {
    'amenazas': 0, 'normales': 0,
    'por_capa': {1: 0, 2: 0, 3: 0, 4: 0, 5: 0},
}


def _motivos_alerta(alerta: dict) -> list[str]:
    motivos = []
    detalle = str(alerta.get('detalle') or alerta.get('detalles') or '').strip()
    if detalle:
        motivos.extend([p.strip() for p in detalle.split('|') if p.strip()])

    if alerta.get('threat_intel'):
        intel = alerta['threat_intel']
        motivos.insert(0, f"Threat Intel global: {intel.get('categoria', 'IP maliciosa')} ({intel.get('fuente', 'feed')})")

    if alerta.get('nuevo'):
        motivos.append('Evento nuevo frente a la linea base de esta maquina')

    if alerta.get('puerto'):
        motivos.append(f"Puerto involucrado: {alerta.get('puerto')}")

    vistos = set()
    limpios = []
    for motivo in motivos:
        clave = motivo.lower()
        if clave in vistos:
            continue
        vistos.add(clave)
        limpios.append(motivo)
        if len(limpios) >= 3:
            break
    return limpios


def _nivel_visible(alerta: dict, feedback: str | None) -> str:
    if feedback == 'ataque_real':
        return 'Ataque confirmado'
    if alerta.get('threat_intel') or alerta.get('capa') in (7, 8):
        return 'Ataque confirmado'
    if alerta.get('clase') == 'critico':
        return 'Ataque confirmado'
    if alerta.get('clase') in ('alto', 'medio'):
        return 'Sospechoso'
    return 'Normal'


def _nivel_visible_clase(nivel_visible: str) -> str:
    return {
        'Ataque confirmado': 'confirmado',
        'Sospechoso': 'sospechoso',
        'Normal': 'normal',
    }.get(nivel_visible, 'sospechoso')


def _decision_sistema(alerta: dict, nivel_visible: str, feedback: str | None) -> str:
    if feedback == 'benigna':
        return 'Patron marcado como esperado. Sentinela lo silencia en eventos futuros.'
    if feedback == 'ataque_real':
        return 'Patron confirmado por operador. Sentinela lo prioriza como riesgo real.'
    if alerta.get('threat_intel'):
        return 'Riesgo validado por inteligencia externa. Se recomienda contencion inmediata.'
    if nivel_visible == 'Ataque confirmado':
        return 'Sentinela prioriza contencion, notificacion y respuesta defensiva.'
    if nivel_visible == 'Sospechoso':
        return 'Sentinela monitorea, correlaciona con IA y espera evidencia adicional antes de bloquear.'
    return 'Sentinela registra el evento como contexto operativo.'


def _enriquecer_alerta(alerta: dict) -> dict:
    enriquecida = dict(alerta)
    feedback = decision_para_alerta(enriquecida)
    nivel_visible = _nivel_visible(enriquecida, feedback)

    enriquecida['fingerprint'] = fingerprint_alerta(enriquecida)
    enriquecida['feedback_decision'] = feedback
    enriquecida['motivos'] = _motivos_alerta(enriquecida)
    enriquecida['nivel_visible'] = nivel_visible
    enriquecida['nivel_visible_clase'] = _nivel_visible_clase(nivel_visible)
    enriquecida['decision_sistema'] = _decision_sistema(enriquecida, nivel_visible, feedback)
    enriquecida['trazabilidad'] = {
        'que_paso': enriquecida.get('tipo', 'Evento observado'),
        'por_que': enriquecida['motivos'],
        'decision': enriquecida['decision_sistema'],
    }
    return enriquecida


def _suprimir_alerta_si_aplica(alerta: dict) -> bool:
    if alerta.get('threat_intel') or alerta.get('capa') in (7, 8):
        return False
    if esta_suprimida(alerta):
        print(f"  🤫 [Feedback] Alerta suprimida como benigna: {fingerprint_alerta(alerta)}")
        return True
    return False

# ── Instancias de las capas 2-6 ──────────────────────────────────────────────
monitor_procesos   = MonitorProcesos()
monitor_integridad = MonitorIntegridad()
monitor_logs       = MonitorLogs()
escaner_superficie = EscanerSuperficie()

loop = None   # definido aqui — antes del callback

def _broadcast_sync(mensaje: dict):
    """Puente síncrono → async para que capa6 pueda hacer broadcast.
    También alimenta el motor de respuesta automática."""
    global loop
    if loop and not loop.is_closed():
        try:
            asyncio.run_coroutine_threadsafe(broadcast(mensaje), loop)
        except Exception as e:
            print(f"  ⚠️  broadcast error: {e}")
    # Si es resultado de análisis IA → procesar respuesta automática
    if mensaje.get("tipo_msg") == "analisis_ia":
        try:
            motor_respuesta.procesar_analisis(mensaje)
        except Exception as e:
            print(f"  ⚠️  Motor respuesta error: {e}")

correlador_ia.callback_broadcast = _broadcast_sync

def _broadcast_respuesta(mensaje: dict):
    """Puente para que motor_respuesta envie mensajes al dashboard."""
    global loop
    if loop and not loop.is_closed():
        try:
            asyncio.run_coroutine_threadsafe(broadcast(mensaje), loop)
        except Exception:
            pass


async def registrar_cliente(ws):
    clientes.add(ws)
    print(f"  🌐 Dashboard conectado ({len(clientes)} activos)")
    await ws.send(json.dumps({
        'tipo_msg': 'estado',
        'msg':      'Conectado a Sentinela - motor de deteccion activo',
        'stats':    dict(stats)
    }))
    try:
        await ws.wait_closed()
    except Exception:
        pass
    finally:
        clientes.discard(ws)
        print(f"  🔌 Dashboard desconectado ({len(clientes)} activos)")

async def broadcast(mensaje: dict):
    if not clientes:
        return
    data = json.dumps(mensaje, ensure_ascii=False)
    await asyncio.gather(*[c.send(data) for c in clientes], return_exceptions=True)

def enviar_alerta(amenaza: dict):
    amenaza['tipo_msg']   = 'alerta'
    amenaza['timestamp']  = datetime.now().strftime("%H:%M:%S")
    if 'capa' not in amenaza:
        amenaza['capa'] = 1
    # Enriquecer con Threat Intel si hay IP
    ip = amenaza.get('ip','')
    if ip:
        intel = threat_intel.consultar_ip(ip)
        if intel:
            amenaza['threat_intel']  = intel
            amenaza['tipo']          = f"[TI] {intel['categoria']}"
            amenaza['nivel']         = '🔴 CRÍTICO'
            amenaza['clase']         = 'critico'
            amenaza['score']         = max(amenaza.get('score',0), 90)
            amenaza['recomendacion'] = f"IP en lista negra global ({intel['fuente']}) — bloquear inmediatamente"
            print(f"  🔴 [Threat Intel] {ip} — {intel['categoria']} ({intel['fuente']})")
    amenaza = _enriquecer_alerta(amenaza)
    if _suprimir_alerta_si_aplica(amenaza):
        return
    stats['amenazas'] += 1
    stats['por_capa'][amenaza['capa']] = stats['por_capa'].get(amenaza['capa'], 0) + 1
    amenaza['stats'] = dict(stats)
    if loop:
        asyncio.run_coroutine_threadsafe(broadcast(amenaza), loop)
    # Correlador IA
    correlador_ia.recibir_alerta(amenaza)
    # Notificaciones y historial PDF
    notificar_alerta(amenaza)
    registrar_alerta_historial(amenaza)

def enviar_normal():
    stats['normales'] += 1
    actualizar_stats_historial(dict(stats))
    if loop and clientes:
        asyncio.run_coroutine_threadsafe(
            broadcast({'tipo_msg': 'normal', 'stats': dict(stats)}), loop)


# ─────────────────────────────────────────────────────────────────────────────
# CAPTURA DE RED
# ─────────────────────────────────────────────────────────────────────────────

def obtener_ip_local() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

# ── Scapy ─────────────────────────────────────────────────────────────────────
def procesar_paquete(pkt):
    if IP not in pkt:
        return
    ip_src = pkt[IP].src
    ip_dst = pkt[IP].dst

    if ip_src == obtener_ip_local() or ip_src.startswith('127.'):
        return

    puerto = None
    bytes_env, bytes_rec = len(pkt), 0
    if TCP in pkt:
        puerto    = pkt[TCP].dport
        bytes_env = len(pkt[TCP].payload) or 64
    elif UDP in pkt:
        puerto    = pkt[UDP].dport
        bytes_env = len(pkt[UDP].payload) or 32

    amenaza = monitor.registrar_conexion(ip_src, puerto, bytes_env, bytes_rec)
    if amenaza:
        enviar_alerta(amenaza)
        print(f"  🔴 {amenaza['nivel']} — {amenaza['tipo']} | {ip_src} | score {amenaza['score']}")
    else:
        enviar_normal()

def hilo_scapy():
    print("  ✅ Scapy activo — capturando paquetes reales")
    sniff(filter="ip", prn=procesar_paquete, store=False, count=0)

# ── Psutil fallback ──────────────────────────────────────────────────────────
def hilo_psutil():
    """
    Psutil no da bytes por conexión — usamos net_io_counters() para medir
    el tráfico total de la interfaz y distribuirlo entre conexiones activas.
    Solo evaluamos con el modelo de IA después de MIN_OBSERVACIONES ciclos.
    """
    print("  ✅ Psutil activo — monitoreando conexiones del sistema")
    ip_local   = obtener_ip_local()
    stats_prev = psutil.net_io_counters()

    while True:
        try:
            stats_now  = psutil.net_io_counters()
            delta_env  = max(0, stats_now.bytes_sent - stats_prev.bytes_sent)
            delta_rec  = max(0, stats_now.bytes_recv - stats_prev.bytes_recv)
            stats_prev = stats_now

            conexiones = psutil.net_connections(kind='inet')
            activas = [
                c for c in conexiones
                if c.raddr
                and not c.raddr.ip.startswith(('127.', '0.', '::1', '169.254'))
                and c.raddr.ip != ip_local
                and c.status == 'ESTABLISHED'
            ]

            if activas:
                n = max(1, len(activas))
                # Distribuir bytes medidos entre conexiones activas
                b_env = max(64,  delta_env // n)
                b_rec = max(32,  delta_rec // n)

                for c in activas:
                    ip     = c.raddr.ip
                    puerto = c.raddr.port
                    amenaza = monitor.registrar_conexion(ip, puerto, bytes_env=b_env, bytes_rec=b_rec)
                    if amenaza:
                        enviar_alerta(amenaza)
                        print(f"  🔴 {amenaza['nivel']} — {amenaza['tipo']} | {ip} | score {amenaza['score']:.1f}")
                    else:
                        enviar_normal()

                total_ext = len({c.raddr.ip for c in activas})
                print(f"  📡 {total_ext} IPs activas | Amenazas sesión: {stats['amenazas']}   ", end='\r')

        except Exception:
            pass

        time.sleep(4)


# ─────────────────────────────────────────────────────────────────────────────
# LECTOR DE alertas_reales.json (para cargar alertas previas al conectar)
# ─────────────────────────────────────────────────────────────────────────────

def cargar_alertas_previas() -> list[dict]:
    """Lee alertas_reales.json y las convierte al formato del dashboard."""
    import os
    path = 'alertas_reales.json'
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
        alertas = []
        for a in data:
            alerta = {
                'tipo_msg':     'alerta',
                'ip':           a.get('ip', '0.0.0.0'),
                'tipo':         a.get('tipo', 'Desconocido'),
                'nivel':        a.get('nivel', 'ALTO'),
                'clase':        a.get('clase', 'alto'),
                'score':        a.get('score', 50),
                'recomendacion': a.get('recomendacion', '—'),
                'timestamp':    a.get('timestamp', '—'),
                'stats':        dict(stats),
            }
            alertas.append(_enriquecer_alerta(alerta))
        return alertas
    except Exception:
        return []

async def enviar_historial(ws):
    """Envía alertas previas a un cliente recién conectado."""
    previas = cargar_alertas_previas()
    for alerta in previas[-20:]:
        try:
            await ws.send(json.dumps(alerta, ensure_ascii=False))
            await asyncio.sleep(0.05)
        except Exception:
            return  # Cliente desconectado — salir silenciosamente


def _responder_ws(ws, mensaje: dict):
    if loop and not loop.is_closed():
        try:
            asyncio.run_coroutine_threadsafe(
                ws.send(json.dumps(mensaje, ensure_ascii=False)),
                loop
            )
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

async def handler(ws):
    """Handler con historial + streaming en tiempo real."""
    clientes.add(ws)
    print(f"  🌐 Dashboard conectado ({len(clientes)} activos)")

    # Enviar estado inicial
    await ws.send(json.dumps({
        'tipo_msg': 'estado',
        'msg':      'Conectado a Sentinela - monitoreo multicapa activo',
        'stats':    dict(stats)
    }))

    # Enviar historial de alertas previas
    await enviar_historial(ws)

    # Escuchar comandos del dashboard (p.ej. botón "Analizar")
    try:
        async for mensaje in ws:
            try:
                cmd = json.loads(mensaje)
                if cmd.get('cmd') == 'analizar_ahora':
                    if correlador_ia.activo:
                        print("  🤖 Análisis ya en curso — ignorando solicitud duplicada")
                    else:
                        print("  🤖 Análisis manual solicitado desde dashboard")
                        threading.Thread(
                            target=correlador_ia.analizar_ahora,
                            kwargs={'forzar': True},
                            daemon=True
                        ).start()
                elif cmd.get('cmd') == 'confirmar_accion':
                    accion_id = cmd.get('accion_id', '')
                    print(f"  ✅ Confirmación recibida: {accion_id}")
                    threading.Thread(
                        target=motor_respuesta.confirmar_accion,
                        args=(accion_id,), daemon=True
                    ).start()
                elif cmd.get('cmd') == 'rechazar_accion':
                    accion_id = cmd.get('accion_id', '')
                    print(f"  ❌ Rechazo recibido: {accion_id}")
                    motor_respuesta.rechazar_accion(accion_id)
                elif cmd.get('cmd') == 'desbloquear_ip':
                    ip = cmd.get('ip', '')
                    print(f"  🔓 Desbloqueo solicitado: {ip}")
                    threading.Thread(
                        target=motor_acciones.desbloquear_ip,
                        args=(ip,), daemon=True
                    ).start()
                elif cmd.get('cmd') == 'desbloquear_todo':
                    print("  🔓 Desbloqueo masivo solicitado")
                    def _desbloquear_todo():
                        resultados = motor_acciones.desbloquear_todas()
                        _broadcast_respuesta({
                            'tipo_msg': 'desbloqueo_masivo',
                            'total': len(resultados),
                            'exitos': sum(1 for r in resultados if r.get('exito')),
                            'timestamp': datetime.now().strftime('%H:%M:%S'),
                        })
                    threading.Thread(target=_desbloquear_todo, daemon=True).start()
                elif cmd.get('cmd') == 'generar_reporte':
                    print("  📄 Reporte PDF manual solicitado")
                    def _gen_reporte():
                        from reporte_pdf import _historial_alertas, _historial_stats
                        ruta = generar_reporte_pdf(
                            list(_historial_alertas), dict(_historial_stats))
                        _broadcast_respuesta({
                            'tipo_msg':  'reporte_generado',
                            'ruta':      ruta,
                            'timestamp': datetime.now().strftime('%H:%M:%S'),
                        })
                    threading.Thread(target=_gen_reporte, daemon=True).start()
                elif cmd.get('cmd') == 'obtener_config':
                    await ws.send(json.dumps({
                        'tipo_msg': 'config_actual',
                        'config': config_publica(),
                        'operador': config_publica_operador(),
                    }, ensure_ascii=False))
                elif cmd.get('cmd') == 'guardar_config':
                    cfg = actualizar_config(cmd.get('config', {}))
                    print("  ⚙️ Configuración de notificaciones actualizada")
                    operador = status_publico_operador()
                    await ws.send(json.dumps({
                        'tipo_msg': 'config_guardada',
                        'config': config_publica(),
                        'operador': config_publica_operador(),
                        'resumen': {
                            'email': bool(cfg.get('email_reportes') and operador.get('email_configurado')),
                            'whatsapp': bool(cfg.get('whatsapp') and operador.get('whatsapp_configurado')),
                        }
                    }, ensure_ascii=False))
                elif cmd.get('cmd') == 'guardar_config_operador':
                    actualizar_config_operador(cmd.get('config', {}))
                    print("  🔐 Configuración interna de Sentinela actualizada")
                    await ws.send(json.dumps({
                        'tipo_msg': 'config_operador_guardada',
                        'operador': config_publica_operador(),
                    }, ensure_ascii=False))
                elif cmd.get('cmd') == 'probar_notificacion':
                    canal = cmd.get('canal', 'todos')
                    print(f"  📨 Prueba de notificación solicitada: {canal}")

                    def _probar():
                        resultado = probar_notificaciones(canal)
                        _responder_ws(ws, {
                            'tipo_msg': 'prueba_notificacion',
                            'resultado': resultado,
                            'timestamp': datetime.now().strftime('%H:%M:%S'),
                        })

                    threading.Thread(
                        target=_probar,
                        daemon=True
                    ).start()
                elif cmd.get('cmd') == 'feedback_alerta':
                    alerta_ref = cmd.get('alerta', {}) or {}
                    decision = str(cmd.get('decision', '')).strip().lower()
                    nota = str(cmd.get('nota', '')).strip()
                    if decision in {'benigna', 'ataque_real'} and alerta_ref:
                        guardado = registrar_feedback(alerta_ref, decision, nota=nota)
                        print(f"  🧠 Feedback guardado: {decision} -> {guardado['fingerprint']}")
                        await ws.send(json.dumps({
                            'tipo_msg': 'feedback_alerta_guardado',
                            'decision': decision,
                            'fingerprint': guardado['fingerprint'],
                            'timestamp': datetime.now().strftime('%H:%M:%S'),
                        }, ensure_ascii=False))
            except Exception:
                pass
    except Exception:
        pass
    finally:
        clientes.discard(ws)
        print(f"  🔌 Dashboard desconectado ({len(clientes)} activos)")


def inicializar_capas():
    """Inicializa capas 2-6 en hilo separado para no bloquear el arranque."""
    try:
        monitor_integridad.inicializar()
    except Exception as e:
        print(f"  ⚠️  Capa 3 init: {e}")
    try:
        escaner_superficie.inicializar()
    except Exception as e:
        print(f"  ⚠️  Capa 5 init: {e}")
    try:
        alertas = monitor_procesos.escaneo_completo()
        for a in alertas:
            enviar_alerta_capa(a)
    except Exception as e:
        print(f"  ⚠️  Capa 2 init: {e}")
    print("  🤖 Capa 6 — Correlación IA activa (análisis cada 2 min)")

def hilo_capas_secundarias():
    """Hilo que ejecuta ciclos de capas 2-5 periódicamente."""
    INTERVALOS = {
        'procesos':   15,   # cada 15s
        'integridad': 60,   # cada 60s
        'logs':       10,   # cada 10s
        'superficie': 30,   # cada 30s
    }
    timers = {k: 0.0 for k in INTERVALOS}

    while True:
        ahora = time.time()
        try:
            if ahora - timers['procesos'] >= INTERVALOS['procesos']:
                timers['procesos'] = ahora
                for a in monitor_procesos.detectar_nuevos_procesos():
                    enviar_alerta_capa(a)

            if ahora - timers['integridad'] >= INTERVALOS['integridad']:
                timers['integridad'] = ahora
                for a in monitor_integridad.ciclo_verificacion():
                    enviar_alerta_capa(a)

            if ahora - timers['logs'] >= INTERVALOS['logs']:
                timers['logs'] = ahora
                for a in monitor_logs.ciclo_analisis():
                    enviar_alerta_capa(a)

            if ahora - timers['superficie'] >= INTERVALOS['superficie']:
                timers['superficie'] = ahora
                for a in escaner_superficie.ciclo_escaneo():
                    enviar_alerta_capa(a)

        except Exception as e:
            pass
        time.sleep(3)

def enviar_alerta_capa(alerta: dict):
    """Envía una alerta de cualquier capa al dashboard, correlador IA y notificaciones."""
    capa = alerta.get('capa', 1)
    alerta['tipo_msg']  = 'alerta'
    alerta['timestamp'] = alerta.get('timestamp') or datetime.now().strftime("%H:%M:%S")
    if 'ip' not in alerta:
        alerta['ip'] = alerta.get('origen', alerta.get('proceso',
                       alerta.get('archivo', alerta.get('servicio', '—'))))
    alerta = _enriquecer_alerta(alerta)
    if _suprimir_alerta_si_aplica(alerta):
        return
    stats['amenazas'] += 1
    stats['por_capa'][capa] = stats['por_capa'].get(capa, 0) + 1
    alerta['stats']     = dict(stats)
    print(f"  🔴 [Capa {capa}] {alerta.get('nivel','')} — {alerta.get('tipo','')} | {alerta['ip']}")
    if loop:
        asyncio.run_coroutine_threadsafe(broadcast(alerta), loop)
    # Correlador IA
    correlador_ia.recibir_alerta(alerta)
    # Notificaciones WhatsApp/email
    notificar_alerta(alerta)
    # Historial para reporte PDF
    registrar_alerta_historial(alerta)

def _broadcast_respuesta(mensaje: dict):
    """Puente para que motor_respuesta envie mensajes al dashboard."""
    global loop
    if loop and not loop.is_closed():
        try:
            asyncio.run_coroutine_threadsafe(broadcast(mensaje), loop)
        except Exception:
            pass


async def main():
    global loop
    loop = asyncio.get_running_loop()

    # Asegurar que los callbacks tengan el loop correcto
    correlador_ia.callback_broadcast   = _broadcast_sync
    motor_respuesta.callback_dashboard = _broadcast_respuesta
    threat_intel.callback_dashboard    = _broadcast_respuesta

    # Hilos de soporte — capa 1 (red)
    threading.Thread(target=monitor.resetear_conteos, daemon=True).start()

    hilo = hilo_scapy if SCAPY_DISPONIBLE else hilo_psutil
    threading.Thread(target=hilo, daemon=True).start()

    # Capas 2-5
    threading.Thread(target=inicializar_capas,        daemon=True).start()
    threading.Thread(target=hilo_capas_secundarias,   daemon=True).start()
    # Capa 6 — correlación IA
    threading.Thread(target=correlador_ia.ciclo_automatico,   daemon=True).start()
    # Capa 7 — Threat Intelligence
    threading.Thread(target=threat_intel.ciclo_actualizacion, daemon=True).start()
    # Capa 8 — Bot/WAF rate tracker cleanup
    threading.Thread(target=detector_bot_waf.limpiar_rate_tracker, daemon=True).start()
    # Reporte PDF semanal automático
    threading.Thread(target=ciclo_reporte_semanal, daemon=True).start()
    print("  📄 Reporte PDF: se genera automáticamente cada lunes a las 8am")

    print("=" * 55)
    print("  🛡️  SENTINELA — SERVIDOR WEBSOCKET")
    print("=" * 55)
    print(f"  🤖 Modelo:   Isolation Forest (150 árboles)")
    print(f"  🔍 Tipos:    6 clases de ataque detectadas")
    print(f"  💻 IP local: {obtener_ip_local()}")
    print(f"  🛡️  Respuesta automática: Modo 2 (60s) + Modo 3 (CRITICA+90%)")
    print(f"  🌐 Capa 7: Threat Intelligence (feeds globales)")
    print(f"  🤖 Capa 8: Bot detection + WAF")
    print(f"  🌐 Abre dashboard.html en tu navegador")
    print(f"  ⏹  Ctrl+C para detener\n")

    async with websockets.serve(handler, "localhost", 8765):
        await asyncio.Future()

def verificar_admin():
    """Verifica si corre como admin. Si no, se reinicia con elevación via ShellExecute."""
    import ctypes, sys
    try:
        es_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        es_admin = False

    if not es_admin:
        print("  ⚠️  Sin permisos — solicitando elevación (aceptá el UAC)...")
        try:
            # ShellExecute con "runas" — abre el UAC directamente
            ret = ctypes.windll.shell32.ShellExecuteW(
                None,           # hwnd
                "runas",        # operación = pedir admin
                sys.executable, # python.exe
                " ".join(f'"{a}"' for a in sys.argv),  # argumentos
                None,           # directorio
                1               # SW_NORMAL
            )
            if ret <= 32:
                print(f"  ❌ Error al elevar (código {ret})")
                print("  👉 Clic derecho en PowerShell → Ejecutar como administrador")
        except Exception as e:
            print(f"  ❌ {e}")
            print("  👉 Clic derecho en PowerShell → Ejecutar como administrador")
        sys.exit(0)
    else:
        print("  ✅ Corriendo como Administrador — bloqueo de firewall habilitado")


if __name__ == "__main__":
    import platform as _plat
    if _plat.system() == "Windows":
        verificar_admin()
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n  ⏹  Servidor detenido.")
        print(f"  📊 Amenazas detectadas esta sesión: {stats['amenazas']}")
