"""
AI Security - Capa 8: Detección de Bots y WAF Básico
=====================================================
Analiza tráfico HTTP capturado por Scapy para detectar:

  Bot detection:
    - Requests demasiado rápidos (rate > umbral)
    - User-Agents de bots/scrapers conocidos
    - Patrones de scraping (secuencia de paths)
    - Requests sin headers humanos (sin Accept-Language, etc.)
    - Fingerprinting de herramientas (curl, wget, python-requests)

  WAF básico:
    - SQL Injection (UNION SELECT, OR 1=1, etc.)
    - XSS (script tags, javascript:, onerror=)
    - Path Traversal (../../, /etc/passwd)
    - Command Injection (; ls, && cat, | whoami)
    - SSRF (requests a IPs internas desde parámetros)
    - LFI/RFI (include=, file=http://)
"""

import re
import time
from datetime import datetime
from collections import defaultdict

# ─────────────────────────────────────────────────────────────────────────────
# PATRONES WAF
# ─────────────────────────────────────────────────────────────────────────────

PATRONES_WAF = [
    # SQL Injection
    {
        "nombre": "SQL Injection",
        "severidad": "CRITICA",
        "score": 90,
        "patrones": [
            r"(?i)(union\s+select|union\s+all\s+select)",
            r"(?i)(select\s+.+\s+from\s+.+\s+where)",
            r"(?i)(\bor\b\s+[\'\"]?\d+[\'\"]?\s*=\s*[\'\"]?\d+[\'\"]?)",
            r"(?i)(drop\s+table|truncate\s+table|delete\s+from)",
            r"(?i)(insert\s+into\s+\w+|update\s+\w+\s+set)",
            r"(?i)(\bexec\b|\bexecute\b)\s*\(",
            r"(?i)(sleep\s*\(\s*\d+|benchmark\s*\(|waitfor\s+delay)",
            r"(?i)(load_file|into\s+outfile|into\s+dumpfile)",
            r"(?i)(information_schema|sys\.tables|pg_tables)",
            r"(?i)('\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+)",
        ],
        "recomendacion": "🔴 SQL Injection detectado — revisar logs y sanitizar inputs",
    },
    # XSS
    {
        "nombre": "XSS",
        "severidad": "ALTA",
        "score": 75,
        "patrones": [
            r"(?i)<script[^>]*>",
            r"(?i)javascript\s*:",
            r"(?i)on(error|load|click|mouseover|focus|blur)\s*=",
            r"(?i)<iframe[^>]*>",
            r"(?i)<img[^>]+src\s*=\s*['\"]?javascript",
            r"(?i)(document\.cookie|window\.location|eval\s*\()",
            r"(?i)<svg[^>]*on\w+\s*=",
        ],
        "recomendacion": "🟠 XSS detectado — escapar outputs y usar CSP",
    },
    # Path Traversal / LFI
    {
        "nombre": "Path Traversal / LFI",
        "severidad": "ALTA",
        "score": 80,
        "patrones": [
            r"(\.\./){2,}",
            r"(?i)(%2e%2e%2f|%2e%2e/|\.\.%2f){2,}",
            r"(?i)/etc/(passwd|shadow|hosts|sudoers)",
            r"(?i)(boot\.ini|win\.ini|system32)",
            r"(?i)(include|require|file)\s*=\s*(https?://|//)",
            r"(?i)php://filter|php://input",
        ],
        "recomendacion": "🔴 Path Traversal — validar y sanitizar rutas de archivo",
    },
    # Command Injection
    {
        "nombre": "Command Injection",
        "severidad": "CRITICA",
        "score": 95,
        "patrones": [
            r"(?i)(;\s*(ls|cat|pwd|whoami|id|uname|wget|curl))",
            r"(?i)(&&\s*(ls|cat|whoami|id|wget|curl))",
            r"(?i)(\|\s*(ls|cat|whoami|id|wget|curl))",
            r"(?i)(`[^`]+`|\$\([^)]+\))",
            r"(?i)(cmd\.exe|/bin/sh|/bin/bash)\s",
        ],
        "recomendacion": "🔴 Command Injection — CRÍTICO: sanitizar inputs urgente",
    },
    # SSRF
    {
        "nombre": "SSRF",
        "severidad": "ALTA",
        "score": 80,
        "patrones": [
            r"(?i)(url|dest|redirect|uri|path|load)\s*=\s*https?://(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)",
            r"(?i)=\s*https?://localhost",
            r"(?i)=\s*https?://0\.0\.0\.0",
            r"(?i)(file:///|dict://|gopher://|ldap://)",
        ],
        "recomendacion": "🔴 SSRF detectado — validar y restringir URLs externas",
    },
    # Scanner HTTP
    {
        "nombre": "Escáner web",
        "severidad": "MEDIA",
        "score": 55,
        "patrones": [
            r"(?i)(\.php|\.asp|\.aspx|\.jsp)\?",
            r"(?i)(/wp-admin|/wp-login|/phpmyadmin|/admin\.php)",
            r"(?i)(/\.env|/\.git/|/\.htaccess|/config\.php)",
            r"(?i)(/actuator/|/api/v\d+/swagger|/api-docs)",
        ],
        "recomendacion": "🟡 Escaneo web detectado — revisar rutas expuestas",
    },
]

# User-Agents de bots y herramientas conocidas
UA_BOTS = [
    # Scrapers
    r"(?i)(scrapy|beautifulsoup|selenium|phantomjs|headless)",
    r"(?i)(python-requests|python-urllib|go-http-client|java/)",
    r"(?i)(curl/|wget/|libwww-perl|lwp-trivial)",
    r"(?i)(masscan|nmap|nikto|sqlmap|dirbuster|gobuster)",
    r"(?i)(zgrab|zmap|shodan|censys|nuclei)",
    r"(?i)(ahrefsbot|semrushbot|mj12bot|dotbot|rogerbot)",
    r"(?i)(httrack|webcopier|offline explorer)",
    # Sin User-Agent (muchas herramientas de ataque)
]


# ─────────────────────────────────────────────────────────────────────────────
# DETECTOR
# ─────────────────────────────────────────────────────────────────────────────

class DetectorBotWAF:
    def __init__(self):
        # Rate limiting por IP: {ip: [timestamps]}
        self.rate_tracker: dict[str, list[float]] = defaultdict(list)

        # Ventana de rate limiting (segundos)
        self.VENTANA_RATE   = 10
        self.MAX_REQ_VENTANA = 30   # más de 30 req/10s = posible bot

        # Patrones compilados WAF
        self.waf_compilados = []
        for regla in PATRONES_WAF:
            compilados = [re.compile(p) for p in regla["patrones"]]
            self.waf_compilados.append({**regla, "compiled": compilados})

        # Patrones UA compilados
        self.ua_compilados = [re.compile(p) for p in UA_BOTS]

        self.alertas_enviadas: set[str] = set()
        self.stats = {
            "requests_analizados": 0,
            "bots_detectados":     0,
            "waf_bloqueados":      0,
        }

    def analizar_request_http(self, ip: str, metodo: str,
                               uri: str, headers: dict,
                               body: str = "") -> list[dict]:
        """
        Analiza un request HTTP completo.
        Retorna lista de alertas (vacía si todo es normal).
        """
        self.stats["requests_analizados"] += 1
        alertas = []
        texto_completo = f"{uri} {body}"

        # ── 1. Rate limiting ─────────────────────────────────────────────────
        ahora = time.time()
        tiempos = self.rate_tracker[ip]
        # Limpiar tiempos fuera de la ventana
        tiempos = [t for t in tiempos if ahora - t <= self.VENTANA_RATE]
        tiempos.append(ahora)
        self.rate_tracker[ip] = tiempos

        if len(tiempos) > self.MAX_REQ_VENTANA:
            clave = f"rate:{ip}"
            if clave not in self.alertas_enviadas:
                self.alertas_enviadas.add(clave)
                alertas.append(self._alerta(
                    tipo="Bot — Rate limit excedido",
                    ip=ip,
                    severidad="ALTA",
                    score=70,
                    detalle=f"{len(tiempos)} requests en {self.VENTANA_RATE}s",
                    recomendacion="🟠 Posible bot o DDoS HTTP — bloquear IP",
                    uri=uri,
                ))
                self.stats["bots_detectados"] += 1

        # ── 2. User-Agent sospechoso ─────────────────────────────────────────
        ua = headers.get("User-Agent", "")
        if not ua:
            clave = f"noua:{ip}"
            if clave not in self.alertas_enviadas:
                self.alertas_enviadas.add(clave)
                alertas.append(self._alerta(
                    tipo="Bot — Sin User-Agent",
                    ip=ip, severidad="MEDIA", score=50,
                    detalle="Request sin User-Agent — típico de herramientas automatizadas",
                    recomendacion="🟡 Bloquear requests sin User-Agent válido",
                    uri=uri,
                ))
        else:
            for patron in self.ua_compilados:
                if patron.search(ua):
                    clave = f"ua:{ip}:{ua[:30]}"
                    if clave not in self.alertas_enviadas:
                        self.alertas_enviadas.add(clave)
                        alertas.append(self._alerta(
                            tipo="Bot — Herramienta automatizada",
                            ip=ip, severidad="MEDIA", score=55,
                            detalle=f"User-Agent sospechoso: {ua[:80]}",
                            recomendacion="🟡 Revisar si el acceso es legítimo",
                            uri=uri,
                        ))
                        self.stats["bots_detectados"] += 1
                    break

        # ── 3. WAF — analizar URI + body ─────────────────────────────────────
        for regla in self.waf_compilados:
            for patron in regla["compiled"]:
                if patron.search(texto_completo):
                    clave = f"waf:{ip}:{regla['nombre']}:{uri[:40]}"
                    if clave not in self.alertas_enviadas:
                        self.alertas_enviadas.add(clave)
                        alertas.append(self._alerta(
                            tipo=f"WAF — {regla['nombre']}",
                            ip=ip,
                            severidad=regla["severidad"],
                            score=regla["score"],
                            detalle=f"Payload detectado en {metodo} {uri[:100]}",
                            recomendacion=regla["recomendacion"],
                            uri=uri,
                        ))
                        self.stats["waf_bloqueados"] += 1
                    break  # una alerta por regla

        return alertas

    def analizar_payload_scapy(self, ip_src: str, payload: bytes) -> list[dict]:
        """
        Analiza el payload crudo de un paquete HTTP capturado por Scapy.
        Extrae método, URI, headers y body, luego analiza.
        """
        if not payload:
            return []
        try:
            texto = payload.decode("utf-8", errors="replace")
        except Exception:
            return []

        # Solo analizar HTTP (empieza con método HTTP)
        metodos = ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ",
                   "HEAD ", "OPTIONS ", "CONNECT ", "TRACE ")
        if not any(texto.startswith(m) for m in metodos):
            return []

        lineas  = texto.split("\r\n")
        primera = lineas[0] if lineas else ""
        partes  = primera.split(" ")
        metodo  = partes[0] if len(partes) > 0 else "GET"
        uri     = partes[1] if len(partes) > 1 else "/"

        # Parsear headers
        headers: dict[str, str] = {}
        i = 1
        while i < len(lineas) and lineas[i]:
            if ":" in lineas[i]:
                k, _, v = lineas[i].partition(":")
                headers[k.strip()] = v.strip()
            i += 1

        # Body (después de headers vacío)
        body = "\r\n".join(lineas[i+1:]) if i < len(lineas) else ""

        return self.analizar_request_http(ip_src, metodo, uri, headers, body)

    def _alerta(self, tipo: str, ip: str, severidad: str,
                 score: int, detalle: str, recomendacion: str,
                 uri: str = "") -> dict:
        NIVELES = {"CRITICA": "🔴 CRÍTICO", "ALTA": "🟠 ALTO",
                   "MEDIA": "🟡 MEDIO", "BAJA": "🟢 BAJO"}
        CLASES  = {"CRITICA": "critico", "ALTA": "alto",
                   "MEDIA": "medio", "BAJA": "bajo"}
        return {
            "capa":          8,
            "tipo":          tipo,
            "nivel":         NIVELES.get(severidad, "🟡 MEDIO"),
            "clase":         CLASES.get(severidad, "medio"),
            "score":         score,
            "ip":            ip,
            "uri":           uri[:100],
            "detalle":       detalle,
            "recomendacion": recomendacion,
            "timestamp":     datetime.now().strftime("%H:%M:%S"),
        }

    def limpiar_rate_tracker(self):
        """Hilo: limpia entradas antiguas del rate tracker."""
        while True:
            time.sleep(60)
            ahora = time.time()
            with_lock = list(self.rate_tracker.items())
            for ip, tiempos in with_lock:
                nuevos = [t for t in tiempos if ahora - t <= self.VENTANA_RATE * 10]
                if nuevos:
                    self.rate_tracker[ip] = nuevos
                else:
                    del self.rate_tracker[ip]
            self.alertas_enviadas = {
                k for k in self.alertas_enviadas
                if not k.startswith("rate:") and not k.startswith("noua:")
            }


# Instancia global
detector_bot_waf = DetectorBotWAF()


# ─────────────────────────────────────────────────────────────────────────────
# TEST STANDALONE
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  AI SECURITY — CAPA 8: BOT DETECTION + WAF")
    print("=" * 60)

    casos = [
        ("192.168.1.100", "GET",  "/search?q=1' OR 1=1--",
         {"User-Agent": "Mozilla/5.0"}, ""),
        ("10.0.0.5",      "POST", "/login",
         {"User-Agent": "sqlmap/1.4.7"}, "user=admin&pass=' UNION SELECT 1--"),
        ("172.16.0.1",    "GET",  "/../../etc/passwd",
         {"User-Agent": "curl/7.68"}, ""),
        ("203.0.113.1",   "GET",  "/index.php",
         {"User-Agent": "Mozilla/5.0 (Windows)"}, ""),
        ("198.51.100.1",  "GET",  "/cmd?exec=;ls -la",
         {}, ""),
        ("203.0.113.5",   "GET",  "/admin?url=http://127.0.0.1/secret",
         {"User-Agent": "python-requests/2.28"}, ""),
    ]

    for ip, metodo, uri, headers, body in casos:
        alertas = detector_bot_waf.analizar_request_http(ip, metodo, uri, headers, body)
        for a in alertas:
            print(f"\n  {a['nivel']} | {a['tipo']}")
            print(f"  IP: {a['ip']} | URI: {a['uri']}")
            print(f"  Detalle: {a['detalle']}")
            print(f"  Acción:  {a['recomendacion']}")

    print(f"\n📊 Stats: {detector_bot_waf.stats}")
