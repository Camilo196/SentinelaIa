"""
🛡️ AI Security - Capa 5: Superficie de Ataque
Escanea tus propios puertos abiertos, detecta servicios expuestos,
y alerta cuando aparecen puertos nuevos o servicios vulnerables.
"""

import socket
import psutil
import json
import os
import time
import platform
import subprocess
import concurrent.futures
from datetime import datetime
from collections import defaultdict

PROCESOS_DEV_CONOCIDOS = {
    'code.exe', 'code', 'cursor.exe', 'cursor',
    'code - insiders.exe', 'windsurf.exe', 'devenv.exe',
    'node.exe', 'npm.exe', 'pnpm.exe', 'yarn.exe', 'python.exe'
}

PROCESOS_SISTEMA_RUIDOSOS = {
    'svchost.exe', 'system', 'system idle process', 'mousocoreworker.exe',
    'msedge.exe', 'chrome.exe', 'searchhost.exe', 'searchindexer.exe',
}

PUERTOS_DEV_COMUNES = {
    3000, 3001, 3002, 3333, 4000, 4173, 4200, 5000, 5001,
    5173, 5174, 5433, 5443, 5500, 5555, 7000, 7070, 8000,
    8081, 8082, 8888,
}

# ─────────────────────────────────────────────────────────────────────────────
# BASE DE CONOCIMIENTO DE PUERTOS
# ─────────────────────────────────────────────────────────────────────────────

# Puertos que NUNCA deberían estar expuestos a internet
PUERTOS_NUNCA_EXPONER = {
    21:    ('FTP',           'critico', 'FTP transmite credenciales en texto plano'),
    22:    ('SSH',           'alto',    'SSH expuesto — limitar a IPs conocidas o usar VPN'),
    23:    ('Telnet',        'critico', 'Telnet sin cifrado — reemplazar por SSH'),
    25:    ('SMTP',          'alto',    'SMTP puede usarse para spam si está mal configurado'),
    53:    ('DNS',           'medio',   'DNS expuesto — verificar que no permita transferencias de zona'),
    80:    ('HTTP',          'bajo',    'HTTP sin cifrado — redirigir a HTTPS'),
    110:   ('POP3',          'alto',    'POP3 transmite credenciales sin cifrar'),
    135:   ('RPC',           'critico', 'RPC de Windows — vector de ataque clásico'),
    139:   ('NetBIOS',       'critico', 'NetBIOS no debe estar expuesto a internet'),
    143:   ('IMAP',          'alto',    'IMAP sin TLS — credenciales expuestas'),
    389:   ('LDAP',          'critico', 'LDAP expuesto — puede filtrar directorio de usuarios'),
    443:   ('HTTPS',         'info',    'HTTPS — verificar certificado y versiones TLS'),
    445:   ('SMB',           'critico', 'SMB expuesto — vector de WannaCry/EternalBlue'),
    1433:  ('MSSQL',         'critico', 'SQL Server expuesto a internet — alto riesgo'),
    1521:  ('Oracle DB',     'critico', 'Oracle DB expuesto — alto riesgo'),
    2049:  ('NFS',           'critico', 'NFS expuesto puede permitir montaje remoto'),
    3306:  ('MySQL',         'critico', 'MySQL expuesto a internet — alto riesgo'),
    3389:  ('RDP',           'critico', 'RDP expuesto — vector principal de ransomware'),
    4444:  ('Backdoor?',     'critico', 'Puerto clásico de Metasploit/meterpreter'),
    5432:  ('PostgreSQL',    'critico', 'PostgreSQL expuesto a internet — alto riesgo'),
    5900:  ('VNC',           'critico', 'VNC frecuentemente sin autenticación fuerte'),
    5985:  ('WinRM HTTP',    'alto',    'WinRM expuesto — administración remota Windows'),
    5986:  ('WinRM HTTPS',   'alto',    'WinRM HTTPS — verificar autenticación'),
    6379:  ('Redis',         'critico', 'Redis sin auth expuesto — puede ser explotado para RCE'),
    8080:  ('HTTP-alt',      'medio',   'Puerto HTTP alternativo expuesto'),
    8443:  ('HTTPS-alt',     'bajo',    'Puerto HTTPS alternativo'),
    9200:  ('Elasticsearch', 'critico', 'Elasticsearch sin auth — miles de DBs comprometidas así'),
    27017: ('MongoDB',       'critico', 'MongoDB sin auth expuesto — miles de DBs comprometidas'),
    5601:  ('Kibana',        'alto',    'Kibana expuesto puede revelar datos de Elasticsearch'),
    6443:  ('Kubernetes',    'alto',    'API de Kubernetes expuesta — verificar autenticación'),
    2375:  ('Docker TCP',    'critico', 'Docker daemon sin TLS — RCE inmediato'),
    2376:  ('Docker TLS',    'alto',    'Docker daemon — verificar autenticación TLS'),
}

# Servicios y versiones conocidas como vulnerables (firma → CVE)
VERSIONES_VULNERABLES = {
    'openssh 7.2': 'CVE-2016-6515',
    'openssh 7.4': 'CVE-2017-15906',
    'apache 2.4.49': 'CVE-2021-41773 (Path Traversal crítico)',
    'apache 2.4.50': 'CVE-2021-42013',
    'nginx 1.18': 'CVE-2021-23017',
    'iis 6.0': 'CVE-2017-7269 (WannaCry vector)',
    'openssh 8.5': 'CVE-2023-38408',
    'vsftpd 2.3.4': 'Backdoor conocido',
    'proftpd 1.3.5': 'CVE-2015-3306',
}

SNAPSHOT_PUERTOS_FILE = "superficie_base.json"

# ─────────────────────────────────────────────────────────────────────────────
# ESCÁNER DE SUPERFICIE
# ─────────────────────────────────────────────────────────────────────────────

class EscanerSuperficie:
    def __init__(self):
        self.es_windows = platform.system() == "Windows"
        self.snapshot_base: dict = {}
        self.alertas_enviadas: set[str] = set()
        self.stats = {
            'puertos_abiertos':    0,
            'puertos_peligrosos':  0,
            'puertos_nuevos':      0,
            'servicios_detectados': 0,
        }

    # ── Obtener puertos abiertos ───────────────────────────────────────────────

    def puertos_escuchando(self) -> dict[int, dict]:
        """
        Retorna dict de {puerto: info} para todos los puertos en LISTEN.
        Incluye el proceso que los tiene abiertos.
        """
        puertos = {}
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status != 'LISTEN':
                    continue
                puerto = conn.laddr.port
                ip     = conn.laddr.ip

                # Obtener proceso dueño
                proceso = '—'
                try:
                    if conn.pid:
                        proc = psutil.Process(conn.pid)
                        proceso = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

                puertos[puerto] = {
                    'ip':      ip,
                    'puerto':  puerto,
                    'pid':     conn.pid,
                    'proceso': proceso,
                    'familia': 'IPv4' if ':' not in ip else 'IPv6',
                }
        except Exception:
            pass
        return puertos

    def banner_grabbing(self, ip: str, puerto: int, timeout: float = 2.0) -> str | None:
        """
        Intenta leer el banner del servicio (versión, software).
        Técnica estándar de enumeración de servicios.
        """
        try:
            with socket.create_connection((ip or '127.0.0.1', puerto), timeout=timeout) as s:
                s.settimeout(timeout)
                # Enviar petición HTTP básica si es web
                if puerto in (80, 8080, 443, 8443):
                    s.send(b'HEAD / HTTP/1.0\r\n\r\n')
                banner = s.recv(256).decode('utf-8', errors='replace').strip()
                return banner[:200] if banner else None
        except Exception:
            return None

    # ── Análisis ──────────────────────────────────────────────────────────────

    # Puertos que son normales en Windows local y NO deben alertarse
    PUERTOS_NORMALES_WINDOWS_LOCAL = {
        135,   # RPC — normal en Windows, solo peligroso si expuesto a internet
        139,   # NetBIOS — normal en LAN Windows
        445,   # SMB — normal en LAN Windows (solo alertar si bind 0.0.0.0 y no es dominio)
        5040,  # Windows service
        7680,  # WUDO (Windows Update peer)
        49152, 49153, 49154, 49155, 49156, 49157,  # RPC dinámico Windows
    }

    def _es_solo_local(self, ip: str) -> bool:
        """True si el puerto solo escucha en loopback o LAN — no expuesto a internet."""
        return ip in ('127.0.0.1', '::1', '0.0.0.0') or                ip.startswith(('192.168.', '10.', '172.16.', '172.17.',
                              '172.18.', '172.19.', '172.2', '172.3.'))

    def analizar_puerto(self, puerto: int, info: dict) -> dict | None:
        """Analiza un puerto y determina su nivel de riesgo."""
        proceso = info.get('proceso', '—')
        proceso_lower = (proceso or '—').lower()
        ip      = info.get('ip', '127.0.0.1')

        # Puertos normales del sistema Windows — nunca alertar
        if puerto in self.PUERTOS_NORMALES_WINDOWS_LOCAL:
            return None

        # Ignorar rangos de puertos dinámicos de Windows (RPC ephemeral)
        if 49152 <= puerto <= 65535:
            return None

        # Ignorar loopback completamente
        if ip in ('127.0.0.1', '::1'):
            return None

        # Herramientas de desarrollo y procesos ruidosos locales:
        # no alertar salvo que usen puertos realmente asociados a backdoors.
        if self._es_solo_local(ip):
            if proceso_lower in PROCESOS_DEV_CONOCIDOS and puerto not in PUERTOS_NUNCA_EXPONER:
                return None
            if proceso_lower in PROCESOS_SISTEMA_RUIDOSOS and puerto in PUERTOS_DEV_COMUNES:
                return None

        # ¿Está en nuestra base de conocimiento?
        conocido = PUERTOS_NUNCA_EXPONER.get(puerto)
        if not conocido:
            # Puerto desconocido — solo alertar si es backdoor conocido
            if puerto in {4444, 5555, 6666, 7777, 9001, 31337, 1337, 12345, 54321, 65535}:
                conocido = ('Backdoor conocido', 'critico',
                            'Puerto usado frecuentemente por herramientas de ataque')
            else:
                return None

        if not conocido:
            return None

        servicio, nivel, detalle_base = conocido
        score = {'critico': 85, 'alto': 65, 'medio': 40, 'bajo': 20, 'info': 10}.get(nivel, 40)

        # SMB/NetBIOS en red local es normal — bajar severidad
        if puerto in (445, 139) and self._es_solo_local(ip):
            nivel = 'medio'
            score = 35
            detalle_base = 'SMB activo en red local — verificar que no esté expuesto a internet'

        # Intentar grab de banner para detectar versión vulnerable
        banner = None
        version_vuln = None
        if nivel in ('critico', 'alto'):
            banner = self.banner_grabbing(ip, puerto)
            if banner:
                banner_lower = banner.lower()
                for firma, cve in VERSIONES_VULNERABLES.items():
                    if firma in banner_lower:
                        version_vuln = cve
                        score = min(score + 15, 100)
                        nivel = 'critico'
                        break

        if nivel == 'info':
            return None  # No alertar puertos informativos (HTTPS normal, etc.)

        return {
            'capa':          5,
            'tipo':          f'Puerto peligroso expuesto: {servicio}',
            'nivel':         {'critico':'🔴 CRÍTICO','alto':'🟠 ALTO','medio':'🟡 MEDIO'}.get(nivel,'🟡 MEDIO'),
            'clase':         nivel if nivel in ('critico','alto','medio') else 'medio',
            'score':         score,
            'puerto':        puerto,
            'servicio':      servicio,
            'proceso':       proceso,
            'ip':            ip,
            'detalle':       (f"{detalle_base}"
                              + (f" | Banner: {banner[:80]}" if banner else "")
                              + (f" | ⚠️ CVE: {version_vuln}" if version_vuln else "")),
            'recomendacion': self._recomendacion_puerto(puerto, nivel, servicio),
            'timestamp':     datetime.now().strftime("%H:%M:%S"),
        }

    def _recomendacion_puerto(self, puerto: int, nivel: str, servicio: str) -> str:
        recs = {
            445:  '🔴 Bloquear SMB en firewall inmediatamente (netsh advfirewall)',
            3389: '🔴 Deshabilitar RDP o moverlo a VPN — es el vector #1 de ransomware',
            22:   '🟠 Configurar autenticación por clave y deshabilitar password auth',
            3306: '🔴 MySQL no debe escuchar en 0.0.0.0 — bind a 127.0.0.1',
            27017:'🔴 MongoDB sin auth expuesto — configurar autenticación urgente',
            6379: '🔴 Redis sin auth — bind a 127.0.0.1 y configurar requirepass',
            9200: '🔴 Elasticsearch expuesto — configurar xpack.security',
            2375: '🔴 Docker sin TLS — RCE posible — deshabilitar TCP socket',
        }
        if puerto in recs:
            return recs[puerto]
        if nivel == 'critico':
            return f'🔴 Cerrar {servicio} (puerto {puerto}) o moverlo detrás de VPN/firewall'
        elif nivel == 'alto':
            return f'🟠 Restringir acceso a {servicio} (puerto {puerto}) con firewall rules'
        else:
            return f'🟡 Revisar si {servicio} (puerto {puerto}) necesita estar accesible'

    # ── Detección de cambios ───────────────────────────────────────────────────

    def crear_snapshot_puertos(self) -> dict:
        """Guarda el estado actual de puertos como línea base."""
        puertos = self.puertos_escuchando()
        snapshot = {
            '_meta': {'creado': datetime.now().isoformat(), 'total': len(puertos)},
            'puertos': {str(p): info for p, info in puertos.items()}
        }
        with open(SNAPSHOT_PUERTOS_FILE, 'w', encoding='utf-8') as f:
            json.dump(snapshot, f, indent=2)
        self.snapshot_base = snapshot
        return snapshot

    def cargar_snapshot_puertos(self) -> bool:
        if not os.path.exists(SNAPSHOT_PUERTOS_FILE):
            return False
        try:
            with open(SNAPSHOT_PUERTOS_FILE, encoding='utf-8') as f:
                self.snapshot_base = json.load(f)
            return True
        except Exception:
            return False

    def detectar_puertos_nuevos(self) -> list[dict]:
        """Detecta puertos que aparecieron desde el último snapshot."""
        if not self.snapshot_base:
            return []

        puertos_base    = set(self.snapshot_base.get('puertos', {}).keys())
        puertos_actuales = self.puertos_escuchando()
        puertos_nuevos  = set(str(p) for p in puertos_actuales.keys()) - puertos_base

        alertas = []
        for puerto_str in puertos_nuevos:
            puerto = int(puerto_str)
            info   = puertos_actuales[puerto]
            proceso_lower = (info.get('proceso', '—') or '—').lower()
            ip = info.get('ip', '127.0.0.1')

            # Evitar ruido por puertos efimeros abiertos por herramientas dev.
            if puerto >= 49152 and proceso_lower in PROCESOS_DEV_CONOCIDOS:
                continue
            if self._es_solo_local(ip):
                if proceso_lower in PROCESOS_DEV_CONOCIDOS and puerto not in PUERTOS_NUNCA_EXPONER:
                    continue
                if proceso_lower in PROCESOS_SISTEMA_RUIDOSOS and puerto in PUERTOS_DEV_COMUNES:
                    continue

            clave  = f"nuevo_puerto:{puerto}"
            if clave in self.alertas_enviadas:
                continue
            self.alertas_enviadas.add(clave)
            self.stats['puertos_nuevos'] += 1

            nivel  = 'alto'
            score  = 55
            proceso = info.get('proceso', '—')

            # Puerto nuevo desconocido en rango sospechoso
            if puerto in PUERTOS_NUNCA_EXPONER:
                info_puerto = PUERTOS_NUNCA_EXPONER[puerto]
                nivel = info_puerto[1]
                score = {'critico':90,'alto':70,'medio':45}.get(nivel, 55)

            alertas.append({
                'capa':          5,
                'tipo':          f'Puerto nuevo abierto: {puerto}',
                'nivel':         {'critico':'🔴 CRÍTICO','alto':'🟠 ALTO','medio':'🟡 MEDIO'}.get(nivel,'🟠 ALTO'),
                'clase':         nivel,
                'score':         score,
                'puerto':        puerto,
                'proceso':       proceso,
                'detalle':       f"Puerto {puerto} abierto por '{proceso}' — no estaba en snapshot base",
                'recomendacion': f'🟠 Verificar por qué {proceso} abrió el puerto {puerto}',
                'timestamp':     datetime.now().strftime("%H:%M:%S"),
            })

        return alertas

    # ── Ciclo principal ────────────────────────────────────────────────────────

    def inicializar(self):
        if not self.cargar_snapshot_puertos():
            print("📸 Creando snapshot base de puertos...")
            self.crear_snapshot_puertos()
            print(f"✅ Snapshot creado")

    def ciclo_escaneo(self) -> list[dict]:
        """Escaneo completo: análisis de puertos + detección de nuevos."""
        alertas = []
        puertos = self.puertos_escuchando()
        self.stats['puertos_abiertos'] = len(puertos)

        for puerto, info in puertos.items():
            alerta = self.analizar_puerto(puerto, info)
            if alerta:
                clave = f"scan:{puerto}:{info.get('proceso','')}"
                if clave not in self.alertas_enviadas:
                    self.alertas_enviadas.add(clave)
                    alertas.append(alerta)
                    self.stats['puertos_peligrosos'] += 1

        alertas += self.detectar_puertos_nuevos()
        return alertas


# ─────────────────────────────────────────────────────────────────────────────
# TEST STANDALONE
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  CAPA 5 — SUPERFICIE DE ATAQUE")
    print("=" * 60)
    escaner = EscanerSuperficie()
    escaner.inicializar()

    print("\n🔍 Escaneando puertos abiertos...\n")
    alertas = escaner.ciclo_escaneo()

    if alertas:
        for a in alertas:
            print(f"  {a['nivel']} | Puerto {a['puerto']} | {a.get('servicio', '—')}")
            print(f"  Proceso: {a.get('proceso', '—')}")
            print(f"  Detalle: {a['detalle']}")
            print(f"  Acción:  {a['recomendacion']}\n")
    else:
        print("  ✅ No se encontraron puertos peligrosamente expuestos")

    print(f"\n📊 Puertos abiertos:   {escaner.stats['puertos_abiertos']}")
    print(f"   Peligrosos:        {escaner.stats['puertos_peligrosos']}")
    print(f"   Nuevos detectados: {escaner.stats['puertos_nuevos']}")
