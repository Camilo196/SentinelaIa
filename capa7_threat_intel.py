"""
AI Security - Capa 7: Threat Intelligence
==========================================
Descarga feeds públicos de IPs maliciosas y las bloquea preventivamente.

Fuentes:
  - AbuseIPDB (top IPs reportadas)
  - Feodo Tracker (botnets bancarios / C2)
  - Emerging Threats (IPs de ataques activos)
  - Blocklist.de (ataques SSH/FTP/SMTP reportados)
  - ThreatFox (IOCs de malware activo)

Actualiza cada 6 horas automáticamente.
"""

import json
import time
import threading
import ipaddress
from datetime import datetime
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import URLError
import re

CACHE_FILE       = "threat_intel_cache.json"
ACTUALIZAR_CADA  = 6 * 3600   # 6 horas en segundos
MIN_CONFIANZA    = 80          # AbuseIPDB: solo IPs con score >= 80%
MAX_IPS_POR_FEED = 5000        # límite por feed para no saturar memoria

# ─────────────────────────────────────────────────────────────────────────────
# FEEDS PÚBLICOS GRATUITOS
# ─────────────────────────────────────────────────────────────────────────────

FEEDS = [
    {
        "nombre":  "Feodo Tracker C2",
        "url":     "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "tipo":    "texto_lineas",
        "categoria": "Botnet/C2",
        "severidad": "CRITICA",
    },
    {
        "nombre":  "Emerging Threats",
        "url":     "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
        "tipo":    "texto_lineas",
        "categoria": "Ataque activo",
        "severidad": "ALTA",
    },
    {
        "nombre":  "Blocklist.de SSH",
        "url":     "https://lists.blocklist.de/lists/ssh.txt",
        "tipo":    "texto_lineas",
        "categoria": "Fuerza bruta SSH",
        "severidad": "ALTA",
    },
    {
        "nombre":  "Blocklist.de All",
        "url":     "https://lists.blocklist.de/lists/all.txt",
        "tipo":    "texto_lineas",
        "categoria": "Múltiples ataques",
        "severidad": "ALTA",
    },
    {
        "nombre":  "CINS Army",
        "url":     "https://cinsscore.com/list/ci-badguys.txt",
        "tipo":    "texto_lineas",
        "categoria": "IPs maliciosas conocidas",
        "severidad": "ALTA",
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# MOTOR DE THREAT INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────

class ThreatIntelligence:
    def __init__(self):
        # Diccionario IP → {categoria, severidad, fuente, primera_vista}
        self.ips_maliciosas: dict[str, dict] = {}
        self.rangos_maliciosos: list[tuple] = []  # (red, info)

        self._lock            = threading.Lock()
        self.ultima_actualizacion = 0.0
        self.stats = {
            "total_ips":     0,
            "feeds_ok":      0,
            "feeds_error":   0,
            "ultima_update": "nunca",
        }

        # Callback para notificar al dashboard
        self.callback_dashboard = None

        # Cargar cache si existe
        self._cargar_cache()

    # ── Cache ──────────────────────────────────────────────────────────────────

    def _cargar_cache(self):
        if not Path(CACHE_FILE).exists():
            return
        try:
            data = json.loads(Path(CACHE_FILE).read_text(encoding="utf-8"))
            with self._lock:
                self.ips_maliciosas      = data.get("ips", {})
                self.ultima_actualizacion = data.get("timestamp", 0)
            total = len(self.ips_maliciosas)
            self.stats["total_ips"]     = total
            self.stats["ultima_update"] = data.get("fecha", "—")
            if total > 0:
                print(f"  🌐 Threat Intel cargado: {total:,} IPs maliciosas conocidas")
        except Exception as e:
            print(f"  ⚠️  Threat Intel cache error: {e}")

    def _guardar_cache(self):
        try:
            data = {
                "ips":       self.ips_maliciosas,
                "timestamp": self.ultima_actualizacion,
                "fecha":     datetime.now().strftime("%Y-%m-%d %H:%M"),
            }
            Path(CACHE_FILE).write_text(
                json.dumps(data, ensure_ascii=False),
                encoding="utf-8"
            )
        except Exception as e:
            print(f"  ⚠️  Threat Intel no pudo guardar cache: {e}")

    # ── Descarga de feeds ──────────────────────────────────────────────────────

    def _descargar_feed(self, feed: dict) -> list[str]:
        """Descarga un feed y retorna lista de IPs."""
        try:
            req = Request(
                feed["url"],
                headers={"User-Agent": "AI-Security-Monitor/1.0"},
            )
            with urlopen(req, timeout=20) as resp:
                texto = resp.read().decode("utf-8", errors="replace")

            ips = []
            for linea in texto.splitlines():
                linea = linea.strip()
                # Ignorar comentarios y líneas vacías
                if not linea or linea.startswith("#") or linea.startswith(";"):
                    continue
                # Extraer IP o CIDR
                match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?)', linea)
                if match:
                    ips.append(match.group(1))
                if len(ips) >= MAX_IPS_POR_FEED:
                    break

            return ips

        except Exception as e:
            print(f"  ⚠️  Feed '{feed['nombre']}' error: {e}")
            return []

    def actualizar(self, forzar: bool = False) -> int:
        """
        Descarga todos los feeds y actualiza la base de IPs maliciosas.
        Retorna número de IPs cargadas.
        """
        ahora = time.time()
        if not forzar and ahora - self.ultima_actualizacion < ACTUALIZAR_CADA:
            return len(self.ips_maliciosas)

        print(f"\n  🌐 [Threat Intel] Actualizando feeds ({len(FEEDS)} fuentes)...")
        nuevas_ips: dict[str, dict] = {}
        feeds_ok = 0

        for feed in FEEDS:
            ips = self._descargar_feed(feed)
            if not ips:
                self.stats["feeds_error"] += 1
                continue

            feeds_ok += 1
            for ip_str in ips:
                try:
                    # Validar que es IP o CIDR válido
                    if "/" in ip_str:
                        ipaddress.ip_network(ip_str, strict=False)
                    else:
                        ipaddress.ip_address(ip_str)

                    # No sobrescribir si ya existe con severidad CRITICA
                    if ip_str in nuevas_ips and nuevas_ips[ip_str]["severidad"] == "CRITICA":
                        continue

                    nuevas_ips[ip_str] = {
                        "categoria": feed["categoria"],
                        "severidad": feed["severidad"],
                        "fuente":    feed["nombre"],
                        "visto":     datetime.now().strftime("%Y-%m-%d"),
                    }
                except ValueError:
                    continue

        with self._lock:
            self.ips_maliciosas       = nuevas_ips
            self.ultima_actualizacion = ahora

        total = len(nuevas_ips)
        self.stats.update({
            "total_ips":     total,
            "feeds_ok":      feeds_ok,
            "feeds_error":   len(FEEDS) - feeds_ok,
            "ultima_update": datetime.now().strftime("%H:%M:%S"),
        })

        self._guardar_cache()
        print(f"  ✅ [Threat Intel] {total:,} IPs maliciosas | {feeds_ok}/{len(FEEDS)} feeds OK")

        # Notificar al dashboard
        if self.callback_dashboard:
            self.callback_dashboard({
                "tipo_msg":  "threat_intel_update",
                "total_ips": total,
                "feeds_ok":  feeds_ok,
                "timestamp": datetime.now().strftime("%H:%M:%S"),
            })

        return total

    # ── Consulta ───────────────────────────────────────────────────────────────

    def consultar_ip(self, ip: str) -> dict | None:
        """
        Verifica si una IP está en la base de threat intel.
        Retorna info de la amenaza o None si es limpia.
        """
        with self._lock:
            # Consulta exacta
            if ip in self.ips_maliciosas:
                return self.ips_maliciosas[ip]

            # Consulta por rango CIDR
            try:
                ip_obj = ipaddress.ip_address(ip)
                for red_str, info in self.ips_maliciosas.items():
                    if "/" in red_str:
                        try:
                            if ip_obj in ipaddress.ip_network(red_str, strict=False):
                                return {**info, "red": red_str}
                        except ValueError:
                            continue
            except ValueError:
                pass

        return None

    def es_maliciosa(self, ip: str) -> bool:
        return self.consultar_ip(ip) is not None

    # ── Ciclo de actualización ─────────────────────────────────────────────────

    def ciclo_actualizacion(self):
        """Hilo que actualiza los feeds periódicamente."""
        # Primera actualización al arrancar
        self.actualizar(forzar=True)
        while True:
            time.sleep(3600)  # revisar cada hora
            self.actualizar()


# ─────────────────────────────────────────────────────────────────────────────
# INSTANCIA GLOBAL
# ─────────────────────────────────────────────────────────────────────────────

threat_intel = ThreatIntelligence()


# ─────────────────────────────────────────────────────────────────────────────
# TEST STANDALONE
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  AI SECURITY — CAPA 7: THREAT INTELLIGENCE")
    print("=" * 60)

    total = threat_intel.actualizar(forzar=True)
    print(f"\n  Total IPs maliciosas conocidas: {total:,}")
    print(f"  Feeds OK: {threat_intel.stats['feeds_ok']}/{len(FEEDS)}")

    # Probar algunas IPs conocidas como maliciosas
    ips_prueba = [
        "185.220.101.5",   # Tor exit node conocido
        "8.8.8.8",         # Google DNS (debe ser limpia)
        "192.168.1.1",     # Red local (debe ser limpia)
    ]
    print("\n  Prueba de consulta:")
    for ip in ips_prueba:
        info = threat_intel.consultar_ip(ip)
        if info:
            print(f"  ⚠️  {ip} → {info['categoria']} ({info['fuente']})")
        else:
            print(f"  ✅ {ip} → limpia")
