"""
🛡️ AI Security - Detector de Ataques de Red v2.0
Módulo 1: Detección con Machine Learning — 6 tipos de ataque
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from datetime import datetime
import json

# ============================================================
# SIMULADOR DE TRÁFICO
# ============================================================

def generar_trafico_normal(n=300):
    np.random.seed(42)
    return pd.DataFrame({
        'bytes_enviados':    np.random.normal(500, 100, n).clip(50, 1500),
        'bytes_recibidos':   np.random.normal(800, 150, n).clip(100, 2000),
        'duracion_seg':      np.random.normal(2, 0.5, n).clip(0.1, 10),
        'num_paquetes':      np.random.normal(20, 5, n).clip(1, 60),
        'puerto_destino':    np.random.choice([80, 443, 8080, 3000], n),
        'intentos_conexion': np.random.randint(1, 3, n),
        'ratio_bytes':       np.random.normal(0.6, 0.1, n).clip(0.1, 1.0),
        'entropia_puertos':  np.random.normal(0.2, 0.05, n).clip(0.0, 1.0),
    })

def generar_trafico_ataque(n=30):
    ataques = []
    por_tipo = max(1, n // 6)

    # 1. Escaneo de puertos
    for _ in range(por_tipo):
        ataques.append({
            'bytes_enviados': np.random.randint(20, 60),
            'bytes_recibidos': np.random.randint(0, 30),
            'duracion_seg': round(np.random.uniform(0.01, 0.1), 3),
            'num_paquetes': np.random.randint(200, 500),
            'puerto_destino': np.random.randint(1, 65535),
            'intentos_conexion': np.random.randint(50, 200),
            'ratio_bytes': round(np.random.uniform(0.85, 1.0), 3),
            'entropia_puertos': round(np.random.uniform(0.8, 1.0), 3),
            'tipo_ataque': 'Escaneo de puertos'
        })
    # 2. Fuerza bruta
    for _ in range(por_tipo):
        ataques.append({
            'bytes_enviados': np.random.randint(200, 400),
            'bytes_recibidos': np.random.randint(100, 200),
            'duracion_seg': round(np.random.uniform(0.5, 2), 3),
            'num_paquetes': np.random.randint(10, 30),
            'puerto_destino': np.random.choice([22, 3389, 21]),
            'intentos_conexion': np.random.randint(100, 500),
            'ratio_bytes': round(np.random.uniform(0.6, 0.8), 3),
            'entropia_puertos': round(np.random.uniform(0.1, 0.3), 3),
            'tipo_ataque': 'Fuerza bruta'
        })
    # 3. DDoS
    for _ in range(por_tipo):
        ataques.append({
            'bytes_enviados': np.random.randint(50000, 200000),
            'bytes_recibidos': np.random.randint(1000, 5000),
            'duracion_seg': round(np.random.uniform(0.001, 0.01), 4),
            'num_paquetes': np.random.randint(5000, 20000),
            'puerto_destino': np.random.choice([80, 443]),
            'intentos_conexion': np.random.randint(1000, 5000),
            'ratio_bytes': round(np.random.uniform(0.95, 1.0), 3),
            'entropia_puertos': round(np.random.uniform(0.0, 0.1), 3),
            'tipo_ataque': 'DDoS'
        })
    # 4. Exfiltración de datos
    for _ in range(por_tipo):
        ataques.append({
            'bytes_enviados': np.random.randint(100000, 500000),
            'bytes_recibidos': np.random.randint(100, 500),
            'duracion_seg': round(np.random.uniform(10, 60), 2),
            'num_paquetes': np.random.randint(500, 2000),
            'puerto_destino': np.random.choice([443, 8443, 4444]),
            'intentos_conexion': np.random.randint(1, 5),
            'ratio_bytes': round(np.random.uniform(0.95, 1.0), 3),
            'entropia_puertos': round(np.random.uniform(0.0, 0.15), 3),
            'tipo_ataque': 'Exfiltración de datos'
        })
    # 5. Anomalía de protocolo
    for _ in range(por_tipo):
        ataques.append({
            'bytes_enviados': np.random.randint(5000, 30000),
            'bytes_recibidos': np.random.randint(5000, 30000),
            'duracion_seg': round(np.random.uniform(0.5, 5), 2),
            'num_paquetes': np.random.randint(300, 1000),
            'puerto_destino': np.random.choice([4444, 6666, 9001, 31337]),
            'intentos_conexion': np.random.randint(10, 80),
            'ratio_bytes': round(np.random.uniform(0.4, 0.6), 3),
            'entropia_puertos': round(np.random.uniform(0.5, 0.7), 3),
            'tipo_ataque': 'Anomalía de protocolo'
        })
    # 6. Posible MitM
    for _ in range(por_tipo):
        ataques.append({
            'bytes_enviados': np.random.randint(800, 3000),
            'bytes_recibidos': np.random.randint(800, 3000),
            'duracion_seg': round(np.random.uniform(1, 10), 2),
            'num_paquetes': np.random.randint(50, 300),
            'puerto_destino': np.random.choice([80, 443, 8080]),
            'intentos_conexion': np.random.randint(5, 30),
            'ratio_bytes': round(np.random.uniform(0.45, 0.55), 3),
            'entropia_puertos': round(np.random.uniform(0.3, 0.5), 3),
            'tipo_ataque': 'Posible MitM'
        })

    return pd.DataFrame(ataques)


# ============================================================
# MODELO DE IA — ISOLATION FOREST MEJORADO
# ============================================================

class DetectorIA:
    def __init__(self):
        self.modelo = IsolationForest(
            contamination=0.05,
            random_state=42,
            n_estimators=150,
        )
        self.scaler = StandardScaler()
        self.entrenado = False
        self._score_min = -0.8
        self._score_max = 0.1
        self.features = [
            'bytes_enviados', 'bytes_recibidos', 'duracion_seg',
            'num_paquetes', 'intentos_conexion', 'ratio_bytes', 'entropia_puertos'
        ]

    def entrenar(self, df_normal):
        print("🧠 Entrenando modelo de IA...")
        df_normal = self._calcular_features_derivadas(df_normal)
        X = df_normal[self.features]
        X_scaled = self.scaler.fit_transform(X)
        self.modelo.fit(X_scaled)
        scores = self.modelo.score_samples(X_scaled)
        self._score_min = float(scores.min()) - 0.3
        self._score_max = float(scores.max())
        self.entrenado = True
        print("✅ Modelo listo!\n")

    def _calcular_features_derivadas(self, df):
        df = df.copy()
        total = df['bytes_enviados'] + df['bytes_recibidos']
        if 'ratio_bytes' not in df.columns:
            df['ratio_bytes'] = (df['bytes_enviados'] / total.replace(0, 1)).round(3)
        if 'entropia_puertos' not in df.columns:
            df['entropia_puertos'] = (df['intentos_conexion'] / 200).clip(0, 1).round(3)
        return df

    def _normalizar_score(self, scores_raw):
        """Convierte scores de Isolation Forest a rango 0-100 (más alto = más peligroso)"""
        rango = self._score_max - self._score_min
        if rango == 0:
            rango = 1
        norm = ((self._score_max - scores_raw) / rango * 100).clip(0, 100)
        return np.round(norm, 1)

    def analizar(self, df_trafico):
        if not self.entrenado:
            return None
        df_trafico = self._calcular_features_derivadas(df_trafico)
        X = df_trafico[self.features]
        X_scaled = self.scaler.transform(X)
        predicciones = self.modelo.predict(X_scaled)
        scores_norm = self._normalizar_score(self.modelo.score_samples(X_scaled))

        df_resultado = df_trafico.copy()
        df_resultado['es_ataque'] = predicciones == -1
        df_resultado['score_riesgo'] = scores_norm
        df_resultado['nivel_riesgo'] = df_resultado['score_riesgo'].apply(clasificar_riesgo)
        return df_resultado

    def analizar_conexion_individual(self, datos: dict) -> dict | None:
        """Analiza una sola conexión. Retorna dict con score, nivel, tipo, recomendación."""
        if not self.entrenado:
            return None
        be = datos.get('bytes_enviados', 0)
        br = datos.get('bytes_recibidos', 0)
        total = be + br
        datos['ratio_bytes'] = round(be / total, 3) if total > 0 else 0.5
        datos['entropia_puertos'] = min(1.0, datos.get('intentos_conexion', 1) / 200)

        df = pd.DataFrame([datos])
        resultado = self.analizar(df)
        if resultado is None or len(resultado) == 0:
            return None

        fila = resultado.iloc[0]
        tipo = clasificar_tipo_ataque(datos)
        return {
            'score':          float(fila['score_riesgo']),
            'nivel':          fila['nivel_riesgo'],
            'es_ataque':      bool(fila['es_ataque']),
            'tipo':           tipo,
            'recomendacion':  obtener_recomendacion(tipo),
            'clase':          nivel_a_clase(fila['nivel_riesgo']),
        }


# ============================================================
# CLASIFICADORES Y HELPERS
# ============================================================

PUERTOS_SENSIBLES   = {22, 3389, 21, 23, 445, 1433, 3306, 5900}
PUERTOS_SOSPECHOSOS = {4444, 6666, 9001, 31337, 1337, 12345, 54321}

def clasificar_tipo_ataque(datos: dict) -> str:
    intentos  = datos.get('intentos_conexion', 0)
    paquetes  = datos.get('num_paquetes', 0)
    bytes_env = datos.get('bytes_enviados', 0)
    puerto    = datos.get('puerto_destino', 0)
    duracion  = datos.get('duracion_seg', 1)
    ratio     = datos.get('ratio_bytes', 0.5)

    if paquetes > 2000 and duracion < 0.1:
        return 'DDoS'
    if bytes_env > 50000 and ratio > 0.9:
        return 'Exfiltración de datos'
    if intentos > 50 and bytes_env < 1000:
        return 'Escaneo de puertos'
    if intentos > 30 and puerto in PUERTOS_SENSIBLES:
        return 'Fuerza bruta'
    if puerto in PUERTOS_SOSPECHOSOS:
        return 'Anomalía de protocolo'
    if 0.45 <= ratio <= 0.55 and paquetes > 30:
        return 'Posible MitM'
    return 'Comportamiento anómalo'

RECOMENDACIONES = {
    'DDoS':                   '🔴 Activar rate limiting, filtrar IP en firewall y notificar ISP',
    'Exfiltración de datos':  '🔴 Bloquear conexión de inmediato y auditar archivos transferidos',
    'Escaneo de puertos':     '🟠 Bloquear IP origen y revisar puertos expuestos',
    'Fuerza bruta':           '🟠 Bloquear IP, activar 2FA y revisar logs de autenticación',
    'Anomalía de protocolo':  '🟡 Inspeccionar tráfico (DPI) y aislar host',
    'Posible MitM':           '🟡 Verificar certificados TLS y revisar tablas ARP',
    'Comportamiento anómalo': '🟡 Monitorear de cerca y correlacionar con otros eventos',
}

def obtener_recomendacion(tipo: str) -> str:
    return RECOMENDACIONES.get(tipo, '⚠️ Investigar manualmente')

def clasificar_riesgo(score: float) -> str:
    if score >= 70:   return '🔴 CRÍTICO'
    elif score >= 50: return '🟠 ALTO'
    elif score >= 30: return '🟡 MEDIO'
    else:             return '🟢 NORMAL'

def nivel_a_clase(nivel: str) -> str:
    if 'CRÍTICO' in nivel: return 'critico'
    if 'ALTO' in nivel:    return 'alto'
    if 'MEDIO' in nivel:   return 'medio'
    return 'normal'


# ============================================================
# SINGLETON — importar desde servidor.py
# ============================================================

_detector_global: DetectorIA | None = None

def obtener_detector() -> DetectorIA:
    global _detector_global
    if _detector_global is None:
        df_normal = generar_trafico_normal(300)
        _detector_global = DetectorIA()
        _detector_global.entrenar(df_normal)
    return _detector_global


# ============================================================
# EJECUCIÓN STANDALONE
# ============================================================

if __name__ == "__main__":
    print("=" * 60)
    print("  🛡️  AI SECURITY — DETECTOR v2.0")
    print("=" * 60)

    df_normal  = generar_trafico_normal(300)
    df_ataques = generar_trafico_ataque(30)
    print(f"   Normal:  {len(df_normal)} conexiones")
    print(f"   Ataques: {len(df_ataques)} ({df_ataques['tipo_ataque'].nunique()} tipos)\n")

    det = DetectorIA()
    det.entrenar(df_normal)

    cols = ['bytes_enviados','bytes_recibidos','duracion_seg',
            'num_paquetes','puerto_destino','intentos_conexion']
    df_mixto = pd.concat([df_normal.sample(40)[cols], df_ataques[cols]],
                         ignore_index=True).sample(frac=1).reset_index(drop=True)

    res = det.analizar(df_mixto)
    amenazas = res[res['es_ataque']]
    normales  = res[~res['es_ataque']]

    print(f"📊 RESULTADOS: {len(amenazas)} amenazas / {len(normales)} normales "
          f"({len(amenazas)/len(res)*100:.1f}% detección)\n")

    alertas = []
    for _, fila in amenazas.iterrows():
        tipo = clasificar_tipo_ataque(fila.to_dict())
        alertas.append({
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'nivel': fila['nivel_riesgo'],
            'score': fila['score_riesgo'],
            'tipo': tipo,
            'detalles': {k: (int(fila[k]) if k != 'duracion_seg' else float(fila[k]))
                         for k in cols if k != 'puerto_destino'},
            'recomendacion': obtener_recomendacion(tipo)
        })
        print(f"  {fila['nivel_riesgo']} | {tipo} | Score {fila['score_riesgo']}")

    with open('alertas.json', 'w', encoding='utf-8') as f:
        json.dump(alertas, f, ensure_ascii=False, indent=2)
    print(f"\n💾 {len(alertas)} alertas guardadas en alertas.json")
