"""
AI Security - Capa 6: Correlacion con IA usando Groq (gratis)
================================================================
SETUP:
  1. Ve a https://console.groq.com
  2. Crea cuenta gratis
  3. API Keys -> Create API Key
  4. Configura la variable de entorno GROQ_API_KEY
"""

import json, time, re, threading, os
from datetime import datetime
from collections import deque

# Intentar requests primero (mejor que urllib para APIs)
try:
    import requests as _req
    _USA_REQUESTS = True
except ImportError:
    from urllib.request import urlopen, Request
    from urllib.error import URLError, HTTPError
    _USA_REQUESTS = False

# =============================================================
# CONFIGURACION
# =============================================================

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()

GROQ_MODEL   = "llama-3.3-70b-versatile"
GROQ_URL     = "https://api.groq.com/openai/v1/chat/completions"
VENTANA_SEG  = 120
MIN_ALERTAS  = 3
MAX_ALERTAS  = 25
COOLDOWN_SEG = 180

PROMPT = """Eres un analista de seguridad (SOC Tier 2).
Recibes alertas de seguridad en JSON de un sistema Windows.
Solo marca un patron_detectado=true cuando haya un tipo de ataque concreto.
Si solo ves comportamiento anomalo, ruido, pocos eventos o evidencia insuficiente,
usa patron_detectado=false o tipo_ataque=null y no sugieras bloquear IPs.
Los eventos Windows 4648, 4776, 4798 y 4799 por si solos suelen ser actividad
administrativa o del sistema. No los llames fuerza bruta si no hay 4625,
origen remoto claro, bloqueo de cuenta o repeticion agresiva con evidencia adicional.
Responde UNICAMENTE con este JSON exacto, sin texto extra:
{
  "severidad": "CRITICA o ALTA o MEDIA o BAJA",
  "titulo": "resumen en una linea",
  "patron_detectado": true,
  "tipo_ataque": "nombre o null",
  "confianza": 80,
  "analisis": "explicacion en 2-3 oraciones",
  "correlaciones": ["correlacion 1"],
  "acciones": [
    {"prioridad": 1, "accion": "accion concreta", "urgencia": "inmediata"}
  ],
  "iocs": ["ip o proceso sospechoso"]
}"""


class CorreladorIA:
    def __init__(self):
        self.cola            = deque(maxlen=200)
        self.ultimo_analisis = 0.0
        self.activo          = False
        self._lock           = threading.Lock()
        self.historial       = []
        self.callback_broadcast = None
        self.ultima_firma_alertas = None
        self.stats = {'alertas_recibidas': 0, 'analisis_realizados': 0, 'patrones_detectados': 0}

    def recibir_alerta(self, a):
        with self._lock:
            a['_ts'] = time.time()
            self.cola.append(a)
            self.stats['alertas_recibidas'] += 1

    def _recientes(self):
        t = time.time()
        with self._lock:
            return [a for a in self.cola if t - a.get('_ts', 0) <= VENTANA_SEG]

    def _puede(self):
        return (not self.activo and
                time.time() - self.ultimo_analisis >= COOLDOWN_SEG and
                len(self._recientes()) >= MIN_ALERTAS)

    def _payload(self, alertas):
        filas = []
        for a in alertas[-MAX_ALERTAS:]:
            filas.append({
                'capa':   a.get('capa', 1),
                'tipo':   a.get('tipo', ''),
                'nivel':  a.get('nivel', ''),
                'score':  a.get('score', 0),
                'origen': a.get('ip') or a.get('proceso') or a.get('archivo') or '',
                'det':    str(a.get('detalle') or '')[:150],
            })
        return json.dumps({'sistema': 'Windows', 'n': len(alertas), 'alertas': filas}, ensure_ascii=False)

    def _firma_alertas(self, alertas):
        muestra = []
        for a in alertas[-MAX_ALERTAS:]:
            muestra.append((
                a.get('capa', 1),
                a.get('tipo', ''),
                a.get('nivel', ''),
                a.get('score', 0),
                a.get('ip') or a.get('proceso') or a.get('archivo') or '',
                str(a.get('detalle') or '')[:80],
            ))
        return tuple(muestra)

    def _llamar_groq(self, payload):
        if not GROQ_API_KEY:
            print("  ⚠️  Capa 6 — GROQ_API_KEY no configurada; se omite correlacion externa")
            return None

        headers = {
            "Content-Type":  "application/json",
            "Authorization": "Bearer " + GROQ_API_KEY,
            "User-Agent":    "python-requests/2.31.0",
            "Accept":        "application/json",
        }
        body = {
            "model": GROQ_MODEL,
            "max_tokens": 800,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": PROMPT},
                {"role": "user",   "content": "Alertas:\n" + payload},
            ],
        }

        print(f"  🌐 [Capa 6] Llamando a Groq ({'requests' if _USA_REQUESTS else 'urllib'})...")

        try:
            if _USA_REQUESTS:
                r = _req.post(GROQ_URL, json=body, headers=headers, timeout=30)
                print(f"  📡 [Capa 6] Status: {r.status_code}")
                if r.status_code != 200:
                    print(f"  ⚠️  Capa 6 — error {r.status_code}: {r.text[:300]}")
                    return None
                datos = r.json()
            else:
                import json as _json
                req_obj = Request(GROQ_URL,
                                  data=json.dumps(body).encode(),
                                  headers=headers, method="POST")
                with urlopen(req_obj, timeout=30) as resp:
                    datos = json.loads(resp.read().decode())

            texto = datos["choices"][0]["message"]["content"].strip()
            print(f"  ✅ [Capa 6] Respuesta OK ({len(texto)} chars)")

            # Limpiar bloques markdown si los hay
            if "```" in texto:
                for bloque in texto.split("```"):
                    bloque = bloque.strip().lstrip("json").strip()
                    if bloque.startswith("{"):
                        texto = bloque
                        break

            # Parsear JSON
            try:
                return json.loads(texto)
            except json.JSONDecodeError:
                m = re.search(r'\{[\s\S]+\}', texto)
                if m:
                    try:
                        return json.loads(m.group())
                    except Exception:
                        pass
                print(f"  ⚠️  Capa 6 — JSON invalido: {texto[:200]}")
                return None

        except Exception as e:
            print(f"  ⚠️  Capa 6 — {type(e).__name__}: {e}")
            return None

    def _msg_dashboard(self, titulo, analisis, severidad="BAJA", extra=None):
        m = {"tipo_msg": "analisis_ia", "severidad": severidad,
             "titulo": titulo, "analisis": analisis,
             "patron_detectado": False, "tipo_ataque": None, "confianza": 0,
             "correlaciones": [], "acciones": [], "iocs": [],
             "alertas_analizadas": 0,
             "timestamp": datetime.now().strftime("%H:%M:%S"),
             "stats": dict(self.stats)}
        if extra:
            m.update(extra)
        if self.callback_broadcast:
            self.callback_broadcast(m)

    def analizar_ahora(self, forzar=False):
        if forzar:
            print(f"  🤖 [Capa 6] Analisis manual solicitado — cola total: {len(self.cola)} alertas")
        if not forzar and not self._puede():
            return None

        # Con forzar=True usar todas las alertas del historial, no solo las recientes
        if forzar:
            with self._lock:
                alertas = list(self.cola)
        else:
            alertas = self._recientes()

        if not alertas:
            self._msg_dashboard(
                "Sin alertas acumuladas todavia",
                "El sistema aun no ha detectado actividad sospechosa. "
                "Deja correr el servidor unos minutos y vuelve a intentarlo.")
            return None

        if len(alertas) < MIN_ALERTAS and not forzar:
            return None

        firma_actual = self._firma_alertas(alertas)
        if forzar and firma_actual == self.ultima_firma_alertas:
            self._msg_dashboard(
                "Sin cambios relevantes desde el ultimo analisis",
                "La IA ya reviso esta misma evidencia. Sentinela sigue monitoreando y volvera a analizar cuando entren eventos nuevos o cambie el patron.",
                "BAJA",
                extra={"sin_cambios": True},
            )
            print("  🤖 [Capa 6] Sin cambios relevantes — evitando reanalisis duplicado")
            return None

        self.activo = True
        self.ultimo_analisis = time.time()
        n = len(alertas)
        print(f"\n  🤖 [Capa 6] Analizando {n} alertas con Groq ({GROQ_MODEL})...")

        try:
            resultado = self._llamar_groq(self._payload(alertas))
            if resultado is None:
                return None

            resultado.update({
                "tipo_msg": "analisis_ia",
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "alertas_analizadas": n,
                "stats": dict(self.stats),
            })
            self.stats["analisis_realizados"] += 1
            if resultado.get("patron_detectado"):
                self.stats["patrones_detectados"] += 1

            self.historial.append(resultado)
            if len(self.historial) > 20:
                self.historial.pop(0)
            self.ultima_firma_alertas = firma_actual

            print(f"  🤖 [Capa 6] {resultado.get('severidad','?')} — {resultado.get('titulo','?')}")
            if self.callback_broadcast:
                self.callback_broadcast(resultado)
            return resultado
        finally:
            self.activo = False

    def ciclo_automatico(self):
        while True:
            try:
                self.analizar_ahora()
            except Exception as e:
                print(f"  ⚠️  Capa 6 ciclo: {e}")
            time.sleep(15)


correlador = CorreladorIA()


if __name__ == "__main__":
    print("=" * 60)
    print("  AI SECURITY — CAPA 6 TEST")
    print("=" * 60)
    print(f"  Usando: {'requests' if _USA_REQUESTS else 'urllib'}")
    print(f"  Key:    {'configurada' if GROQ_API_KEY else 'no configurada'}")

    alertas_prueba = [
        {"capa":1,"tipo":"Comportamiento anomalo","nivel":"ALTO","score":68,
         "ip":"185.220.101.5","detalle":"Trafico inusual sostenido"},
        {"capa":2,"tipo":"Proceso sospechoso","nivel":"ALTO","score":55,
         "proceso":"updater.exe","detalle":"Proceso en ruta inusual"},
        {"capa":3,"tipo":"Ejecutable en temp","nivel":"ALTO","score":75,
         "archivo":"update.exe","detalle":"Ejecutable nuevo en C:\\Temp"},
        {"capa":5,"tipo":"Puerto 4444 abierto","nivel":"CRITICO","score":90,
         "puerto":4444,"proceso":"updater.exe","detalle":"Puerto backdoor"},
    ]

    for a in alertas_prueba:
        correlador.recibir_alerta(a)

    print(f"\nEnviando {len(alertas_prueba)} alertas...\n")
    r = correlador.analizar_ahora(forzar=True)

    if r:
        print(f"\n{'='*60}")
        print(f"  SEVERIDAD: {r.get('severidad')}")
        print(f"  TITULO:    {r.get('titulo')}")
        print(f"  ANALISIS:  {r.get('analisis')}")
        for ac in r.get("acciones", []):
            print(f"  [{ac.get('urgencia','?').upper()}] {ac.get('accion','')}")
        if r.get("iocs"):
            print(f"  IOCs: {', '.join(r['iocs'])}")
        print("=" * 60)
    else:
        print("\n  Sin resultado.")
