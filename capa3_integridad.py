"""
🛡️ AI Security - Capa 3: Integridad de Archivos
Calcula hashes SHA-256 de archivos críticos y detecta modificaciones inesperadas.
Similar a AIDE / Tripwire pero construido en Python.
"""

import os
import hashlib
import json
import time
import platform
import threading
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# ARCHIVOS Y DIRECTORIOS A MONITOREAR
# ─────────────────────────────────────────────────────────────────────────────

RUTAS_CRITICAS_WINDOWS = [
    # Ejecutables del sistema
    r"C:\Windows\System32\lsass.exe",
    r"C:\Windows\System32\services.exe",
    r"C:\Windows\System32\winlogon.exe",
    r"C:\Windows\System32\svchost.exe",
    r"C:\Windows\System32\csrss.exe",
    r"C:\Windows\System32\wininit.exe",
    r"C:\Windows\System32\ntoskrnl.exe",
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\System32\powershell.exe",
    r"C:\Windows\SysWOW64\cmd.exe",
    # Configuración de red
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:\Windows\System32\drivers\etc\networks",
    # Registro exportado (si existe)
    r"C:\Windows\System32\config\SAM",
]

RUTAS_CRITICAS_LINUX = [
    # Autenticación y usuarios
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
    "/etc/ssh/sshd_config",
    # Binarios del sistema
    "/bin/bash", "/bin/sh", "/usr/bin/sudo", "/usr/bin/ssh",
    "/usr/bin/python3", "/sbin/init",
    # Red
    "/etc/hosts", "/etc/resolv.conf", "/etc/iptables/rules.v4",
    # Cron
    "/etc/crontab", "/var/spool/cron/",
    # Servicios
    "/etc/systemd/system/",
]

# Extensiones sospechosas que nunca deberían aparecer en directorios del sistema
EXTENSIONES_SOSPECHOSAS = {
    '.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse',
    '.wsf', '.wsh', '.scr', '.pif', '.com', '.hta',
    '.dll', '.sys',                              # solo si aparecen en rutas inusuales
}

# Directorios donde NUNCA deberían aparecer ejecutables creados recientemente
DIRS_VIGILADOS_WINDOWS = [
    "C:\\Windows\\Temp",
    "C:\\Temp",
    # AppData\Local\Temp only for truly suspicious subdirs
    # (excluded: pip/Python temp files are legitimate there)
]

# Procesos/carpetas legítimas en temp — NO alertar
ORIGEN_TEMP_LEGIT = {
    'pip', 'python', 'python3', 'installer', 'setup',
    'update', 'install', 'pypi', 'wheel', 'distutils',
    'numpy', 'scipy', 'sklearn', 'pandas', 'matplotlib',
    'scapy', 'websockets', 'psutil', 'pkg_resources',
    'conda', 'mamba', 'venv', 'virtualenv',
    # Windows legit temp
    'msiexec', 'windowsupdate', 'wusa', 'dotnet',
    'vcredist', 'directx', 'office',
}

DIRS_VIGILADOS_LINUX = [
    "/tmp", "/var/tmp", "/dev/shm",
    "/home",
]

# ─────────────────────────────────────────────────────────────────────────────
# MONITOR DE INTEGRIDAD
# ─────────────────────────────────────────────────────────────────────────────

SNAPSHOT_FILE = "integridad_base.json"

class MonitorIntegridad:
    def __init__(self):
        self.es_windows = platform.system() == "Windows"
        self.rutas_criticas = (RUTAS_CRITICAS_WINDOWS if self.es_windows
                                else RUTAS_CRITICAS_LINUX)
        self.dirs_vigilados = (DIRS_VIGILADOS_WINDOWS if self.es_windows
                                else DIRS_VIGILADOS_LINUX)
        self.snapshot_base: dict[str, dict] = {}
        self.alertas_enviadas: set[str] = set()
        self.stats = {
            'archivos_monitoreados': 0,
            'modificados':           0,
            'nuevos_sospechosos':    0,
        }
        self._lock = threading.Lock()

    # ── Hashing ───────────────────────────────────────────────────────────────

    def hash_archivo(self, ruta: str) -> str | None:
        """Calcula SHA-256 de un archivo. Retorna None si no es accesible."""
        try:
            h = hashlib.sha256()
            with open(ruta, 'rb') as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, FileNotFoundError, OSError):
            return None

    def info_archivo(self, ruta: str) -> dict | None:
        """Retorna hash + metadatos de un archivo."""
        try:
            stat  = os.stat(ruta)
            sha   = self.hash_archivo(ruta)
            if sha is None:
                return None
            return {
                'hash':     sha,
                'size':     stat.st_size,
                'mtime':    stat.st_mtime,
                'ctime':    stat.st_ctime,
            }
        except Exception:
            return None

    # ── Snapshot base ─────────────────────────────────────────────────────────

    def crear_snapshot_base(self) -> dict:
        """
        Toma una fotografía del estado actual de los archivos críticos.
        Se llama una sola vez al arrancar el sistema por primera vez.
        """
        print("📸 Creando snapshot base de integridad...")
        snapshot = {}
        count = 0
        for ruta in self.rutas_criticas:
            p = Path(ruta)
            if p.is_file():
                info = self.info_archivo(str(p))
                if info:
                    snapshot[str(p)] = info
                    count += 1
            elif p.is_dir():
                for archivo in p.rglob('*'):
                    if archivo.is_file():
                        info = self.info_archivo(str(archivo))
                        if info:
                            snapshot[str(archivo)] = info
                            count += 1

        snapshot['_meta'] = {
            'creado': datetime.now().isoformat(),
            'total_archivos': count,
            'plataforma': platform.system(),
        }

        with open(SNAPSHOT_FILE, 'w', encoding='utf-8') as f:
            json.dump(snapshot, f, indent=2)

        self.snapshot_base = snapshot
        self.stats['archivos_monitoreados'] = count
        print(f"✅ Snapshot creado: {count} archivos guardados en {SNAPSHOT_FILE}")
        return snapshot

    def cargar_snapshot_base(self) -> bool:
        """Carga snapshot desde disco. Retorna False si no existe."""
        if not os.path.exists(SNAPSHOT_FILE):
            return False
        try:
            with open(SNAPSHOT_FILE, encoding='utf-8') as f:
                self.snapshot_base = json.load(f)
            total = self.snapshot_base.get('_meta', {}).get('total_archivos', 0)
            self.stats['archivos_monitoreados'] = total
            return True
        except Exception:
            return False

    def inicializar(self):
        """Carga snapshot o lo crea si no existe."""
        if not self.cargar_snapshot_base():
            print("⚠️  No hay snapshot base — creando uno ahora...")
            self.crear_snapshot_base()
        else:
            total = self.stats['archivos_monitoreados']
            print(f"✅ Snapshot cargado: {total} archivos monitoreados")

    # ── Verificación ──────────────────────────────────────────────────────────

    def verificar_integridad(self) -> list[dict]:
        """
        Compara estado actual vs snapshot base.
        Retorna lista de alertas por archivos modificados, eliminados o nuevos.
        """
        with self._lock:
            alertas = []
            if not self.snapshot_base:
                return []

            for ruta, info_base in self.snapshot_base.items():
                if ruta == '_meta':
                    continue

                if not os.path.exists(ruta):
                    alerta = self._alerta_archivo(
                        ruta, 'Archivo crítico eliminado', 'critico', 90,
                        f"El archivo fue eliminado o movido",
                        "🔴 Restaurar desde backup y revisar logs de acceso"
                    )
                    alertas.append(alerta)
                    continue

                info_actual = self.info_archivo(ruta)
                if info_actual is None:
                    continue

                # Hash diferente = modificación
                if info_actual['hash'] != info_base['hash']:
                    tiempo_desde_base = info_actual['mtime'] - info_base['mtime']
                    alerta = self._alerta_archivo(
                        ruta, 'Archivo crítico modificado', 'critico', 95,
                        f"Hash SHA-256 cambió | "
                        f"Tamaño: {info_base['size']}B → {info_actual['size']}B | "
                        f"Modificado hace {abs(int(tiempo_desde_base))}s",
                        "🔴 ALERTA MÁXIMA: Posible rootkit o malware — aislar sistema"
                    )
                    clave = f"mod:{ruta}"
                    if clave not in self.alertas_enviadas:
                        self.alertas_enviadas.add(clave)
                        alertas.append(alerta)

            self.stats['modificados'] = len(alertas)
            return alertas

    def vigilar_directorios_temp(self) -> list[dict]:
        """
        Busca ejecutables nuevos en directorios temporales.
        Malware frecuentemente se escribe en /tmp o %TEMP%.
        """
        alertas = []
        ahora = time.time()

        for directorio in self.dirs_vigilados:
            if not os.path.exists(directorio):
                continue
            try:
                for archivo in Path(directorio).rglob('*'):
                    if not archivo.is_file():
                        continue

                    extension = archivo.suffix.lower()
                    if extension not in EXTENSIONES_SOSPECHOSAS:
                        continue

                    # Solo alertar archivos creados en las últimas 2 horas
                    try:
                        edad_segundos = ahora - archivo.stat().st_ctime
                        if edad_segundos > 7200:
                            continue
                    except Exception:
                        continue

                    # Filtrar archivos de orígenes legítimos conocidos
                    nombre_lower = archivo.name.lower()
                    ruta_lower   = str(archivo).lower()
                    es_legit = any(term in ruta_lower for term in ORIGEN_TEMP_LEGIT)
                    # También ignorar archivos con nombres de librerías conocidas
                    libs_conocidas = ('numpy', 'scipy', 'sklearn', 'pandas',
                                      'scapy', 'websockets', 'psutil', 'matplotlib',
                                      'f2py', 'openblas', 'msvcp', 'vcomp',
                                      'libsci', 'vc_red', 'estimator')
                    es_lib = any(lib in nombre_lower for lib in libs_conocidas)
                    if es_legit or es_lib:
                        continue

                    clave = f"nuevo:{str(archivo)}"
                    if clave in self.alertas_enviadas:
                        continue
                    self.alertas_enviadas.add(clave)

                    sha = self.hash_archivo(str(archivo))
                    alerta = self._alerta_archivo(
                        str(archivo),
                        'Ejecutable en directorio temporal',
                        'alto', 75,
                        (f"Archivo {extension} recién creado en {directorio} | "
                         f"SHA256: {sha[:16]}...") if sha else "hash no disponible",
                        f"🟠 Analizar '{archivo.name}' — posible dropper/malware"
                    )
                    alertas.append(alerta)
                    self.stats['nuevos_sospechosos'] += 1

            except (PermissionError, OSError):
                continue

        return alertas

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _alerta_archivo(self, ruta: str, tipo: str, nivel: str,
                         score: int, detalle: str, recomendacion: str) -> dict:
        NIVELES = {'critico': '🔴 CRÍTICO', 'alto': '🟠 ALTO', 'medio': '🟡 MEDIO'}
        nombre = os.path.basename(ruta)
        return {
            'capa':          3,
            'tipo':          tipo,
            'nivel':         NIVELES.get(nivel, '🟡 MEDIO'),
            'clase':         nivel,
            'score':         score,
            'archivo':       nombre,
            'ruta_completa': ruta,
            'detalle':       detalle,
            'recomendacion': recomendacion,
            'timestamp':     datetime.now().strftime("%H:%M:%S"),
        }

    def ciclo_verificacion(self) -> list[dict]:
        """Ejecuta verificación completa: integridad + directorios temporales."""
        alertas = self.verificar_integridad()
        alertas += self.vigilar_directorios_temp()
        return alertas


# ─────────────────────────────────────────────────────────────────────────────
# TEST STANDALONE
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  CAPA 3 — INTEGRIDAD DE ARCHIVOS")
    print("=" * 60)

    monitor = MonitorIntegridad()
    monitor.inicializar()

    print("\n🔍 Verificando integridad...\n")
    alertas = monitor.ciclo_verificacion()

    if alertas:
        for a in alertas:
            print(f"  {a['nivel']} | {a['tipo']}")
            print(f"  Archivo: {a['archivo']}")
            print(f"  Detalle: {a['detalle']}")
            print(f"  Acción:  {a['recomendacion']}\n")
    else:
        print("  ✅ Todos los archivos críticos intactos")

    print(f"\n📊 Monitoreados: {monitor.stats['archivos_monitoreados']}")
    print(f"   Modificados:  {monitor.stats['modificados']}")
    print(f"   Sospechosos:  {monitor.stats['nuevos_sospechosos']}")
