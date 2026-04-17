"""
🛡️ AI Security - Módulo 3
Monitor de tráfico REAL con detección de IPs sospechosas
"""

import psutil
import socket
import json
import time
import threading
from datetime import datetime
from collections import defaultdict

# ── Intentar importar scapy (requiere Npcap en Windows) ──────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP
    SCAPY_DISPONIBLE = True
except Exception:
    SCAPY_DISPONIBLE = False
    print("⚠️  Scapy no disponible — usando monitor de conexiones activas (psutil)")

# ─────────────────────────────────────────────────────────────────────────────
# DETECTOR DE AMENAZAS
# Analiza comportamiento de IPs en tiempo real
# ─────────────────────────────────────────────────────────────────────────────

class DetectorRed:
    def __init__(self):
        self.conteo_ip    = defaultdict(int)     # paquetes por IP
        self.puertos_ip   = defaultdict(set)     # puertos visitados por IP
        self.intentos_ip  = defaultdict(int)     # intentos de conexión por IP
        self.alertas      = []
        self.ips_bloqueadas = set()

        # Umbrales para detectar ataques
        self.UMBRAL_PAQUETES  = 2000  # subido — tráfico normal de Google/etc puede ser alto
        self.UMBRAL_PUERTOS   = 15    # muchos puertos distintos = escaneo
        self.UMBRAL_INTENTOS  = 50    # muchos intentos = fuerza bruta

        # IPs y rangos conocidos como legítimos (lista blanca)
        self.LISTA_BLANCA = {
            # Google
            '172.217.', '142.250.', '216.58.', '74.125.',
            '64.233.', '66.249.', '209.85.',
            # Cloudflare
            '1.1.1.1', '1.0.0.1', '104.16.', '104.17.',
            '104.18.', '104.19.',
            # Microsoft / Windows Update
            '13.107.', '20.190.', '40.76.', '52.109.',
            '52.113.', '23.79.',
            # Akamai CDN
            '23.0.', '23.1.', '23.2.', '23.3.',
            # Amazon AWS
            '54.230.', '52.84.', '54.239.',
            # Telmex Colombia / Claro Colombia (ISP local)
            '181.48.', '181.49.', '181.50.', '181.51.',
            '190.24.', '190.25.', '190.26.',
        }

        # IPs ya alertadas — para no repetir
        self.alertas_enviadas = set()

    def en_lista_blanca(self, ip):
        """Verifica si la IP es de un servicio conocido legítimo"""
        return any(ip.startswith(prefijo) for prefijo in self.LISTA_BLANCA)

    def analizar_ip(self, ip_origen, puerto_destino=None):
        """Analiza una IP y determina si es sospechosa"""
        if ip_origen in self.ips_bloqueadas:
            return None
        if self.en_lista_blanca(ip_origen):
            return None

        self.conteo_ip[ip_origen] += 1
        if puerto_destino:
            self.puertos_ip[ip_origen].add(puerto_destino)
            # Puertos sensibles = más intentos contados
            if puerto_destino in [22, 3389, 21, 23, 445, 1433, 3306]:
                self.intentos_ip[ip_origen] += 3
            else:
                self.intentos_ip[ip_origen] += 1

        amenaza = self._clasificar(ip_origen)
        if amenaza:
            clave = f"{ip_origen}:{amenaza['tipo']}"
            if clave in self.alertas_enviadas:
                return None  # Ya alertamos sobre esta IP+tipo
            self.alertas_enviadas.add(clave)
        return amenaza

    def _clasificar(self, ip):
        """Clasifica el tipo de amenaza según comportamiento"""
        paquetes  = self.conteo_ip[ip]
        puertos   = len(self.puertos_ip[ip])
        intentos  = self.intentos_ip[ip]

        if paquetes > self.UMBRAL_PAQUETES:
            return {
                'ip': ip, 'tipo': 'DDoS',
                'nivel': 'CRÍTICO', 'clase': 'critico',
                'score': min(95, 70 + paquetes // 20),
                'detalle': f'{paquetes} paquetes detectados',
                'recomendacion': 'Activar rate limiting — bloquear IP',
            }
        if puertos > self.UMBRAL_PUERTOS:
            return {
                'ip': ip, 'tipo': 'Escaneo de puertos',
                'nivel': 'CRÍTICO', 'clase': 'critico',
                'score': min(90, 60 + puertos * 2),
                'detalle': f'{puertos} puertos escaneados',
                'recomendacion': 'Bloquear IP origen inmediatamente',
            }
        if intentos > self.UMBRAL_INTENTOS:
            return {
                'ip': ip, 'tipo': 'Fuerza bruta',
                'nivel': 'ALTO', 'clase': 'alto',
                'score': min(85, 55 + intentos // 5),
                'detalle': f'{intentos} intentos de conexión',
                'recomendacion': 'Bloquear IP y activar 2FA',
            }
        return None

    def bloquear_ip(self, ip):
        """Registra una IP como bloqueada"""
        self.ips_bloqueadas.add(ip)
        print(f"  🚫 IP bloqueada: {ip}")

    def resetear_conteos(self):
        """Resetea conteos cada 60 segundos para evitar acumulación"""
        while True:
            time.sleep(60)
            self.conteo_ip.clear()
            self.puertos_ip.clear()
            self.intentos_ip.clear()
            self.alertas_enviadas.clear()  # permitir re-alertar en el próximo ciclo

# ─────────────────────────────────────────────────────────────────────────────
# MONITOR CON SCAPY (tráfico real en tiempo real)
# ─────────────────────────────────────────────────────────────────────────────

detector = DetectorRed()
alertas_generadas = []

def procesar_paquete(pkt):
    """Callback que recibe cada paquete capturado"""
    if IP not in pkt:
        return

    ip_origen  = pkt[IP].src
    ip_destino = pkt[IP].dst
    puerto     = None

    if TCP in pkt:
        puerto = pkt[TCP].dport
    elif UDP in pkt:
        puerto = pkt[UDP].dport

    # Ignorar tráfico local propio
    ip_local = obtener_ip_local()
    if ip_origen == ip_local or ip_origen.startswith('127.'):
        return

    amenaza = detector.analizar_ip(ip_origen, puerto)

    if amenaza:
        amenaza['timestamp'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alertas_generadas.append(amenaza)
        guardar_alertas()
        imprimir_alerta(amenaza)

def imprimir_alerta(a):
    nivel = "🔴" if a['clase'] == 'critico' else "🟠"
    print(f"\n  {nivel} {a['nivel']} — {a['tipo']}")
    print(f"     IP:     {a['ip']}")
    print(f"     Score:  {a['score']}/100")
    print(f"     Dato:   {a['detalle']}")
    print(f"     Acción: {a['recomendacion']}")

def guardar_alertas():
    """Guarda alertas en JSON para que el dashboard las lea"""
    with open('alertas_reales.json', 'w', encoding='utf-8') as f:
        json.dump(alertas_generadas, f, ensure_ascii=False, indent=2)

# ─────────────────────────────────────────────────────────────────────────────
# MONITOR CON PSUTIL (conexiones activas — sin Npcap)
# ─────────────────────────────────────────────────────────────────────────────

def obtener_ip_local():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def monitor_psutil():
    """
    Monitorea conexiones activas del sistema con psutil.
    Funciona sin Npcap — menos detallado pero siempre disponible.
    """
    print("  Usando monitor de conexiones activas (psutil)...")
    ips_vistas = set()

    while True:
        try:
            conexiones = psutil.net_connections(kind='inet')
            for c in conexiones:
                if not c.raddr:
                    continue
                ip_remota = c.raddr.ip
                puerto    = c.raddr.port

                # Ignorar IPs locales y loopback
                if ip_remota.startswith(('127.', '0.', '::1', '169.254')):
                    continue

                amenaza = detector.analizar_ip(ip_remota, puerto)
                if amenaza:
                    clave = f"{ip_remota}:{amenaza['tipo']}"
                    if clave not in ips_vistas:
                        ips_vistas.add(clave)
                        amenaza['timestamp'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        alertas_generadas.append(amenaza)
                        guardar_alertas()
                        imprimir_alerta(amenaza)

            # Mostrar resumen cada 10 segundos
            total_ips = len(set(c.raddr.ip for c in conexiones if c.raddr))
            print(f"  📡 Conexiones activas: {total_ips} IPs externas — "
                  f"Amenazas detectadas: {len(alertas_generadas)}", end='\r')

        except Exception as e:
            print(f"\n  ⚠️  Error: {e}")

        time.sleep(3)

# ─────────────────────────────────────────────────────────────────────────────
# MOSTRAR INFO DE RED LOCAL
# ─────────────────────────────────────────────────────────────────────────────

def mostrar_info_red():
    print("\n  📡 Interfaces de red detectadas:")
    interfaces = psutil.net_if_addrs()
    for nombre, addrs in interfaces.items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith('127.'):
                print(f"     {nombre}: {addr.address}")
    print(f"\n  💻 Tu IP local: {obtener_ip_local()}")

# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  AI SECURITY — MONITOR DE RED REAL v1.0")
    print("=" * 60)

    mostrar_info_red()

    # Hilo para resetear conteos cada 60s
    t = threading.Thread(target=detector.resetear_conteos, daemon=True)
    t.start()

    print("\n  🔍 Iniciando monitoreo... (Ctrl+C para detener)\n")

    try:
        if SCAPY_DISPONIBLE:
            print("  ✅ Scapy + Npcap detectados — capturando paquetes reales\n")
            sniff(
                filter="ip",           # Solo paquetes IP
                prn=procesar_paquete,  # Función por cada paquete
                store=False,           # No guardar en RAM
                count=0                # Infinito
            )
        else:
            monitor_psutil()

    except KeyboardInterrupt:
        print("\n\n  ⏹  Monitor detenido.")
        print(f"  📊 Total amenazas detectadas: {len(alertas_generadas)}")
        if alertas_generadas:
            print("  💾 Alertas guardadas en: alertas_reales.json")
        print("=" * 60)
