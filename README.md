# Sentinela

Sentinela es una plataforma de monitoreo y defensa asistida para Windows que observa varias capas del sistema, correlaciona eventos y presenta alertas en tiempo real en un dashboard.

## Capacidades principales

- monitoreo de red y conexiones activas
- analisis de procesos sospechosos
- integridad de archivos
- lectura de eventos y logs del sistema
- analisis de puertos y superficie expuesta
- correlacion asistida por IA
- threat intelligence
- alertas por email y WhatsApp
- respuesta automatica guiada

## Tecnologias

- Python
- websockets
- psutil
- scapy
- HTML, CSS y JavaScript
- Groq API para correlacion externa

## Configuracion local

1. Copia `sentinelai_config.example.json` a `sentinelai_config.json`
2. Copia `sentinela_operador.example.json` a `sentinela_operador.json`
3. Configura tus credenciales locales
4. Define la variable de entorno `GROQ_API_KEY`
5. Ejecuta `python servidor.py`

## Archivos sensibles

El repositorio ignora por defecto:

- configuraciones locales con credenciales
- cache de threat intel
- snapshots y alertas generadas en local
- lista negra local

## Dashboard

Abre `dashboard.html` en tu navegador mientras `servidor.py` esta corriendo.
