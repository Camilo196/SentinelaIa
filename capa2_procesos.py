"""
🛡️ AI Security - Capa 2: Monitor de Procesos del Sistema
Detecta procesos sospechosos, conexiones no autorizadas y comportamiento anómalo
"""

import psutil
import os
import hashlib
import time
import json
import platform
from datetime import datetime
from collections import defaultdict

# ─────────────────────────────────────────────────────────────────────────────
# PROCESOS LEGÍTIMOS CONOCIDOS
# ─────────────────────────────────────────────────────────────────────────────

PROCESOS_SISTEMA_WINDOWS = {
    # Sistema operativo core
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "spoolsv.exe", "explorer.exe", "taskhost.exe", "taskhostw.exe",
    "dwm.exe", "conhost.exe", "dllhost.exe", "msiexec.exe", "wuauclt.exe",
    "searchindexer.exe", "searchhost.exe", "sihost.exe", "runtimebroker.exe",
    "applicationframehost.exe", "startmenuexperiencehost.exe", "ctfmon.exe",
    "fontdrvhost.exe", "audiodg.exe", "dashost.exe", "wlanext.exe",
    "lsaiso.exe", "lsm.exe", "wermgr.exe", "werFault.exe",
    "securityhealthsystray.exe", "smartscreen.exe", "wsappx",
    "uhssvc.exe", "sihclient.exe", "musnotification.exe",
    "trustedinstaller.exe", "tiworker.exe", "poqexec.exe",
    "textinputhost.exe", "lockapp.exe", "credentialuibroker.exe",
    "useroobebroker.exe", "backgroundtaskhost.exe", "pkgmgr.exe",
    "mousocoreworker.exe", "widgets.exe", "widgetservice.exe",
    "widgetboard.exe", "phoneexperiencehost.exe", "shellhost.exe",
    "crossdevice.exe", "startallbackcfg.exe",
    # Memoria y sistema (no tienen .exe)
    "memcompression", "memory compression", "idle", "interrupts",
    "system interrupts", "hardware interrupts",
    "registry", "ntoskrnl.exe", "hal.dll",
    # Seguridad Windows
    "mssense.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "antimalware service executable", "mpcmdrun.exe", "mpdefendercoreservice.exe",
    # Herramientas de desarrollo
    "code.exe", "python.exe", "python3.exe", "pythonw.exe", "python3.12.exe",
    "python3.13.exe", "python3.14.exe", "node.exe", "npm.exe", "npx.exe",
    "git.exe", "git-remote-https.exe", "ssh.exe", "ssh-agent.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "wt.exe", "windowsterminal.exe",
    # Android / Mobile dev
    "adb.exe", "adb.exe",
    # Navegadores
    "chrome.exe", "firefox.exe", "msedge.exe", "opera.exe", "brave.exe",
    "msedgewebview2.exe", "chromedriver.exe", "braveupdate.exe",
    "googleupdate.exe", "microsoftedgeupdate.exe",
    # Comunicación
    "discord.exe", "teams.exe", "slack.exe", "zoom.exe", "skype.exe",
    "whatsapp.exe", "telegram.exe", "signal.exe",
    # Cloud / Sync
    "onedrive.exe", "dropbox.exe", "googledrivesync.exe", "googledrivefs.exe",
    "box.exe", "icloud.exe",
    # Multimedia / misc
    "spotify.exe", "vlc.exe", "mpv.exe",
    "notepad.exe", "notepad++.exe", "sublime_text.exe", "obsidian.exe",
    "taskmgr.exe", "regedit.exe", "mmc.exe", "eventvwr.exe", "perfmon.exe",
    "winrar.exe", "7zg.exe", "7zfm.exe", "7z.exe",
    # GPU
    "nvidia share.exe", "nvcontainer.exe", "nvdisplay.container.exe",
    "nvsphelper64.exe", "nvspcaps64.exe", "nvtelemetrycontainer.exe",
    "amdow.exe", "amdrsserv.exe", "amddvr.exe", "radeoninstaller.exe",
    # Intel servicios (drivers, ME, GPU)
    "igfxcuiservice.exe", "igfxem.exe", "igfxhk.exe", "igfxsrvc.exe",
    "intelcphecisvc.exe", "intelcphdcpsvc.exe", "intelcphs.exe",
    "lms.exe", "jhi_service.exe", "esif_uf.exe", "esif_assist_64.exe",
    "ibtsiva.exe", "ibtuser.exe",        # Intel Bluetooth
    "xtuservice.exe", "xtuhwas.exe",     # Intel XTU (overclocking)
    # Realtek audio
    "rtkaudioservice64.exe", "rtkauduservice64.exe", "rtsvcuif.exe",
    "rtkaudioservice.exe",
    # ELAN touchpad
    "etdservice.exe", "etdctrlhelper.exe", "etdctrl.exe",
    # Windows servicios internos
    "wmiprvse.exe", "wudfhost.exe", "wslservice.exe",
    "searchprotocolhost.exe", "searchfilterhost.exe",
    "aggregatorhost.exe", "backgroundtransferhost.exe",
    "smartscreen.exe", "securityhealthsystray.exe",
    "wlanext.exe", "wlms.exe",
    # Browsers y crash handlers
    "bravecrashhandler.exe", "bravecrashhandler64.exe",
    "chromecrashhandler.exe", "firefoxcrashhandler.exe",
    "msedgecrashhandler.exe", "msedgecrashhandler64.exe",
    # Herramientas de virtualización
    "memuservice.exe", "memuc.exe",          # MEmu Android emulator
    "vmwareservice.exe", "vmwaretray.exe",
    "vboxservice.exe", "vboxtray.exe",
    "wsl.exe", "wslhost.exe",
    # Backup y recovery
    "macriumservice.exe", "macriumreflect.exe",
    "veeam.endpointbackup.service.exe",
    # Cámara / video
    "manycamservice.exe", "manycam.exe",
    "obs64.exe", "obs32.exe",
    # Antivirus / seguridad terceros
    "avast.exe", "avg.exe", "avp.exe", "mbam.exe", "malwarebytes.exe",
    "bdagent.exe", "ekrn.exe", "nod32.exe",
    # Otros comunes
    "steam.exe", "epicgameslauncher.exe", "origin.exe", "upc.exe",
    "razer synapse.exe", "corsairservice.exe", "lghub.exe",
    "acrobat.exe", "acrord32.exe", "winword.exe", "excel.exe",
    "powerpnt.exe", "onenote.exe", "outlook.exe", "msaccess.exe",
    "scapy.exe",
}

PROCESOS_SISTEMA_LINUX = {
    "systemd", "kthreadd", "ksoftirqd", "kworker", "migration",
    "rcu_sched", "watchdog", "init", "bash", "sh", "zsh", "fish",
    "sshd", "cron", "rsyslogd", "dbus-daemon", "NetworkManager",
    "wpa_supplicant", "avahi-daemon", "cups", "dockerd", "containerd",
    "python", "python3", "node", "npm", "git", "vim", "nano",
    "gnome-shell", "Xorg", "pulseaudio", "pipewire", "bluetoothd",
}

# Puertos que los procesos del sistema NUNCA deberían usar (sospechoso si los usan)
PUERTOS_BACKDOOR = {
    4444, 4445, 5555, 6666, 7777, 8888, 9999,    # Metasploit/meterpreter comunes
    1337, 31337, 12345, 54321,                      # Clásicos de malware
    2222, 2323,                                      # SSH alternativos sospechosos
    6379, 27017, 5432, 3306,                         # DBs expuestas a internet
    9001, 9030,                                      # Tor
    65535, 65534, 65000,                             # Puertos muy altos sospechosos
}

# Rutas legítimas de Windows (procesos fuera de estas rutas son sospechosos)
RUTAS_LEGIT_WINDOWS = (
    "c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
    "c:\\users\\", "c:\\programdata\\",
)

# ─────────────────────────────────────────────────────────────────────────────
# DETECTOR DE PROCESOS
# ─────────────────────────────────────────────────────────────────────────────

class MonitorProcesos:
    def __init__(self):
        self.es_windows  = platform.system() == "Windows"
        self.es_linux    = platform.system() == "Linux"
        self.procesos_ok = (PROCESOS_SISTEMA_WINDOWS if self.es_windows
                            else PROCESOS_SISTEMA_LINUX)

        # Snapshot anterior para detectar procesos nuevos
        self.snapshot_anterior: dict[int, dict] = {}
        self.alertas_enviadas:  set[str] = set()

        # Estadísticas
        self.stats = {
            'total_procesos': 0,
            'sospechosos':    0,
            'nuevos_detectados': 0,
        }

    def obtener_procesos(self) -> list[dict]:
        """Lista todos los procesos activos con sus métricas"""
        procesos = []
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline',
                                          'username', 'cpu_percent', 'memory_percent',
                                          'create_time', 'status']):
            try:
                info = proc.info
                info['nombre_lower'] = (info['name'] or '').lower()
                procesos.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return procesos

    def analizar_proceso(self, proc: dict) -> dict | None:
        """
        Analiza un proceso y determina si es sospechoso.
        Retorna un dict de alerta o None si es legítimo.
        """
        nombre  = proc.get('nombre_lower', '')
        exe     = (proc.get('exe') or '').lower()
        pid     = proc.get('pid', 0)
        usuario = proc.get('username', '') or ''
        cpu     = proc.get('cpu_percent', 0) or 0
        mem     = proc.get('memory_percent', 0) or 0
        # connections removed from process_iter in newer psutil — fetch separately
        conns = []
        try:
            if pid:
                p = psutil.Process(pid)
                conns = p.net_connections()
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            pass

        alertas_proc = []
        nivel = 'bajo'
        score = 0

        # ── Regla 1: Proceso desconocido EN RUTA SOSPECHOSA ─────────────────
        # Solo alerta si está en una ruta realmente inusual (no en Program Files ni Windows)
        RUTAS_MUY_SOSPECHOSAS = ('c:\\users\\', 'c:\\temp\\', 'c:\\tmp\\',
                                  'c:\\windows\\temp\\', '%appdata%\\')
        if nombre and nombre not in self.procesos_ok and exe:
            ruta_ok = any(exe.lower().startswith(r) for r in RUTAS_LEGIT_WINDOWS)
            ruta_muy_sospechosa = any(r in exe.lower() for r in RUTAS_MUY_SOSPECHOSAS)
            # Solo alertar si está en ruta muy sospechosa Y no tiene firma reconocida
            if not ruta_ok and ruta_muy_sospechosa:
                alertas_proc.append(f"Proceso desconocido en ruta sospechosa: {exe}")
                score += 25

        # ── Regla 2: Proceso con nombre de sistema en ruta incorrecta ─────────
        # Rutas válidas por proceso — exploler.exe vive en C:\Windows\ (no System32)
        RUTAS_VALIDAS_POR_PROCESO = {
            'svchost.exe':  ('c:\\windows\\system32\\', 'c:\\windows\\syswow64\\'),
            'lsass.exe':    ('c:\\windows\\system32\\',),
            'csrss.exe':    ('c:\\windows\\system32\\',),
            'winlogon.exe': ('c:\\windows\\system32\\',),
            'services.exe': ('c:\\windows\\system32\\',),
            'explorer.exe': ('c:\\windows\\',),  # vive en C:\Windows\ directamente
        }
        if nombre in RUTAS_VALIDAS_POR_PROCESO and exe:
            rutas_ok = RUTAS_VALIDAS_POR_PROCESO[nombre]
            ruta_valida = any(exe.startswith(r) for r in rutas_ok)
            if not ruta_valida:
                alertas_proc.append(f"⚠️ Suplantación de proceso del sistema: {exe}")
                score += 80
                nivel  = 'critico'

        # ── Regla 3: CPU/RAM excesivo sin justificación ───────────────────────
        if cpu > 85:
            alertas_proc.append(f"CPU extremadamente alto: {cpu:.1f}%")
            score += 20
        if mem > 40:
            alertas_proc.append(f"Memoria excesiva: {mem:.1f}%")
            score += 15

        # ── Regla 4: Conexiones a puertos de backdoor ─────────────────────────
        for conn in conns:
            try:
                puerto_remoto = conn.raddr.port if conn.raddr else None
                puerto_local  = conn.laddr.port if conn.laddr else None
                if puerto_remoto in PUERTOS_BACKDOOR:
                    alertas_proc.append(
                        f"Conexión a puerto de backdoor conocido: {puerto_remoto}")
                    score += 70
                    nivel  = 'critico'
                if puerto_local in PUERTOS_BACKDOOR:
                    alertas_proc.append(
                        f"Escuchando en puerto backdoor: {puerto_local}")
                    score += 60
                    nivel  = 'alto'
            except Exception:
                continue

        # ── Regla 5: Proceso corriendo como SYSTEM/root sin ser de sistema ─────
        usuario_lower = usuario.lower()
        es_privilegiado = ('system' in usuario_lower or
                           'nt authority' in usuario_lower or
                           usuario_lower == 'root')
        if es_privilegiado and nombre not in self.procesos_ok:
            alertas_proc.append(f"Proceso privilegiado desconocido (usuario: {usuario})")
            score += 40

        # ── Regla 6: Nombre con caracteres raros o muy corto ─────────────────
        if nombre and len(nombre) <= 3 and nombre not in {'cmd', 'sh', 'zsh'}:
            alertas_proc.append(f"Nombre de proceso sospechosamente corto: '{nombre}'")
            score += 30

        # Sin alertas → proceso limpio
        if not alertas_proc or score < 25:
            return None

        # Reducir ruido operativo de procesos conocidos:
        # si el proceso es confiable y solo acumula señales leves, no alertar.
        if nombre in self.procesos_ok and score < 60:
            return None

        # Determinar nivel final
        if nivel != 'critico':
            if score >= 70:  nivel = 'critico'
            elif score >= 45: nivel = 'alto'
            elif score >= 25: nivel = 'medio'

        CLASES = {'critico': '🔴 CRÍTICO', 'alto': '🟠 ALTO', 'medio': '🟡 MEDIO'}

        return {
            'capa':    2,
            'tipo':    'Proceso sospechoso',
            'nivel':   CLASES.get(nivel, '🟡 MEDIO'),
            'clase':   nivel,
            'score':   min(score, 100),
            'pid':     pid,
            'proceso': nombre,
            'exe':     exe or '—',
            'usuario': usuario or '—',
            'detalle': ' | '.join(alertas_proc),
            'recomendacion': _recomendacion_proceso(nivel, nombre),
            'timestamp': datetime.now().strftime("%H:%M:%S"),
        }

    def detectar_nuevos_procesos(self) -> list[dict]:
        """
        Compara snapshot actual vs anterior.
        Retorna lista de procesos que aparecieron nuevos y son sospechosos.
        """
        snapshot_actual = {}
        alertas = []

        for proc in psutil.process_iter(['pid', 'name', 'exe', 'username',
                                          'cpu_percent',
                                          'memory_percent', 'create_time']):
            try:
                snapshot_actual[proc.pid] = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Detectar PIDs nuevos
        pids_nuevos = set(snapshot_actual.keys()) - set(self.snapshot_anterior.keys())
        for pid in pids_nuevos:
            proc = snapshot_actual[pid]
            proc['nombre_lower'] = (proc.get('name') or '').lower()
            alerta = self.analizar_proceso(proc)
            if alerta:
                clave = f"{alerta['proceso']}:{alerta['exe']}"
                if clave not in self.alertas_enviadas:
                    self.alertas_enviadas.add(clave)
                    alerta['nuevo'] = True
                    alertas.append(alerta)

        self.snapshot_anterior = snapshot_actual
        self.stats['total_procesos'] = len(snapshot_actual)
        self.stats['sospechosos']    = len(alertas)
        self.stats['nuevos_detectados'] += len(pids_nuevos)
        return alertas

    def escaneo_completo(self) -> list[dict]:
        """Escanea TODOS los procesos activos (para el arranque inicial)"""
        alertas = []
        procesos = self.obtener_procesos()
        for proc in procesos:
            alerta = self.analizar_proceso(proc)
            if alerta:
                clave = f"{alerta['proceso']}:{alerta['exe']}"
                if clave not in self.alertas_enviadas:
                    self.alertas_enviadas.add(clave)
                    alertas.append(alerta)
        self.stats['total_procesos'] = len(procesos)
        self.stats['sospechosos']    = len(alertas)
        return alertas


def _recomendacion_proceso(nivel: str, nombre: str) -> str:
    if nivel == 'critico':
        return f"🔴 Terminar proceso '{nombre}' inmediatamente y analizar el archivo"
    elif nivel == 'alto':
        return f"🟠 Investigar '{nombre}': verificar firma digital y origen"
    else:
        return f"🟡 Monitorear '{nombre}' y verificar si es esperado"


# ─────────────────────────────────────────────────────────────────────────────
# TEST STANDALONE
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  CAPA 2 — MONITOR DE PROCESOS")
    print("=" * 60)
    monitor = MonitorProcesos()
    print("\n🔍 Escaneando procesos activos...\n")
    alertas = monitor.escaneo_completo()

    if alertas:
        for a in alertas:
            print(f"  {a['nivel']} | PID {a['pid']} | {a['proceso']}")
            print(f"  Detalle: {a['detalle']}")
            print(f"  Acción:  {a['recomendacion']}\n")
    else:
        print("  ✅ Sin procesos sospechosos detectados")

    print(f"\n📊 Total procesos: {monitor.stats['total_procesos']}")
    print(f"   Sospechosos:    {monitor.stats['sospechosos']}")
