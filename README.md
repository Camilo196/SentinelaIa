# Sentinela

Sentinela es una plataforma de monitoreo y defensa asistida para Windows que observa multiples capas del sistema, correlaciona senales de riesgo y presenta alertas en tiempo real en un dashboard claro y orientado a decision.

Su objetivo no es mostrar "todo", sino destacar lo que realmente merece atencion: menos ruido, mejor contexto y una lectura mas util del riesgo operativo.

## Que hace

Sentinela combina monitoreo continuo, trazabilidad y respuesta guiada para ayudar a detectar actividad sospechosa antes de que escale.

Capacidades principales:

- monitoreo de red y conexiones activas
- analisis de procesos sospechosos
- integridad basica de archivos
- lectura de eventos y logs del sistema
- analisis de puertos y superficie expuesta
- correlacion asistida por IA
- threat intelligence con feeds externos
- alertas por email y WhatsApp
- respuesta automatica guiada por severidad
- dashboard en tiempo real con enfoque comercial y operativo

## Enfoque del producto

Sentinela esta pensado para:

- pequenas empresas
- desarrolladores y equipos tecnicos
- entornos que necesitan visibilidad sin complejidad excesiva
- esquemas de servicio gestionado donde el criterio humano sigue siendo importante

La filosofia del proyecto es simple:

- un sistema que detecta todo no necesariamente ayuda
- un sistema que prioriza lo correcto genera confianza

## Arquitectura general

El proyecto se organiza por capas:

- Capa 1: monitoreo de red y comportamiento anomalo
- Capa 2: procesos del sistema
- Capa 3: integridad de archivos
- Capa 4: logs y eventos del sistema
- Capa 5: puertos y superficie expuesta
- Capa 6: correlacion asistida por IA
- Capa 7: threat intelligence
- Capa 8: deteccion de bots y WAF

Archivo principal:

- `servidor.py`: orquesta las capas, el dashboard, las notificaciones y la respuesta automatica

Interfaz:

- `dashboard.html`: panel visual en tiempo real para revisar alertas, diagnostico, notificaciones y decisiones

## Tecnologias

Backend:

- Python
- websockets
- psutil
- scapy
- subprocess y netsh para acciones defensivas en Windows

Deteccion y correlacion:

- Isolation Forest para deteccion de anomalias
- Groq API para correlacion externa asistida

Frontend:

- HTML
- CSS
- JavaScript
- WebSocket para tiempo real

Integraciones:

- SMTP / Gmail
- WhatsApp por Twilio HTTP API
- feeds externos de threat intelligence

Persistencia local:

- JSON para configuraciones, snapshots, feedback y cache

## Ejecucion rapida

1. Clona el repositorio.
2. Copia `sentinelai_config.example.json` como `sentinelai_config.json`.
3. Copia `sentinela_operador.example.json` como `sentinela_operador.json`.
4. Completa tus credenciales locales.
5. Define la variable de entorno `GROQ_API_KEY`.
6. Ejecuta:

```powershell
python servidor.py
```

7. Abre `dashboard.html` en tu navegador.

## Configuracion local

Configuracion del cliente:

- `sentinelai_config.json`
- empresa
- contacto
- destino de correo
- destino de WhatsApp
- reglas de notificacion

Configuracion privada del operador:

- `sentinela_operador.json`
- SMTP
- remitente
- Twilio
- canales internos de Sentinela

La clave de Groq ya no vive en el codigo. Debe definirse por variable de entorno:

```powershell
$env:GROQ_API_KEY="tu_api_key"
python servidor.py
```

## Archivos sensibles

El repositorio ignora por defecto:

- configuraciones locales con credenciales
- cache de threat intelligence
- snapshots y alertas generadas en local
- lista negra local
- archivos temporales y `__pycache__`

Los archivos de ejemplo incluidos en el repo sirven como plantilla segura para configurar un entorno nuevo sin exponer secretos reales.

## Estado del proyecto

Sentinela esta en una etapa fuerte como:

- MVP tecnico
- demo comercial
- servicio gestionado para clientes pequenos o medianos

Todavia puede evolucionar en:

- empaquetado e instalacion
- autenticacion y roles
- persistencia mas robusta
- despliegue multi-cliente mas formal

## Como presentar Sentinela

La forma correcta de explicarlo no es:

- "un sistema que detecta eventos"

La forma correcta es:

- "una plataforma que monitorea en tiempo real, reduce falsas alarmas y escala cuando detecta senales que realmente importan"

## Repositorio

Si quieres probar el proyecto:

- corre `servidor.py`
- abre el dashboard
- configura tus destinos de aviso
- valida correo, WhatsApp y lectura asistida

Si quieres usarlo como base comercial:

- revisa `MODELO_VENTA_SENTINELA.md`

## Aviso

Sentinela es una plataforma de apoyo a monitoreo y defensa. No sustituye por si sola una operacion completa de ciberseguridad, pero si puede convertirse en una capa muy util de visibilidad, priorizacion y respuesta guiada.
