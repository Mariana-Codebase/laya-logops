# Laya LogOps

Plataforma para recibir logs de red en tiempo real (VCO, vManage, HAProxy y Juniper) y etiquetarlos con **Laya**, un modelo de decisiones con probabilidades calibradas ([convaiinnovations/laya](https://huggingface.co/convaiinnovations/laya), Apache 2.0).

[![Abrir en Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Mariana-Codebase/laya-logops/blob/main/notebooks/colab_deploy.ipynb)

![dashboard](docs/dashboard.png)

## Desplegar en la web con Google Colab

El botón de arriba abre `notebooks/colab_deploy.ipynb`. Con **Ejecutar todo** instala, baja Laya, arranca el servidor (en GPU T4 si la activas) y da un link público HTTPS por túnel de Cloudflare, protegido con una clave aleatoria (`?key=...`). Los equipos envían logs a `POST <link>/ingest/<fuente>` con el header `X-API-Key`. Si el repo es privado, agrega el secreto `GITHUB_TOKEN` en Colab. El link cambia en cada ejecución y Colab apaga la sesión tras ~90 min sin uso.

Para un servidor propio: `docker build -t laya-logops . && docker run -p 8000:7860 -e LOGOPS_ACCESS_KEY=<clave> laya-logops`.

## Cómo funciona

```
syslog UDP / HTTP ──► parser por fabricante ──► plantilla (variables enmascaradas)
                                                     │
                         ¿plantilla nueva? ──sí──► cola ──► Laya (hilo aparte, por lotes)
                                                     │                 │
                                                     ▼                 ▼
                                         SQLite (eventos)   reglas del fabricante + Laya
                                                     │          ├─ coinciden → auto
                                                     ▼          ├─ Laya duda → regla, auto
                                             dashboard en vivo  └─ conflicto / sin regla y Laya duda → revisión humana
```

- **Laya no está en la ruta caliente.** Cada log se reduce a una plantilla (IPs, puertos, interfaces, números enmascarados). Laya etiqueta cada plantilla una sola vez y todos los logs de ese patrón heredan las etiquetas. En la prueba, 16.000 logs simulados dieron 117 plantillas.
- **Etiquetas:** categoría (seguridad, conectividad, rendimiento, configuración, rutina), severidad (info, menor, mayor, crítica), si requiere acción, ruta (`auto` / `review`) y quién etiquetó (`laya`, `laya+rules`, `rules`, `human`).
- **Severidad:** si el fabricante la trae (PRI de syslog, severidad de vManage/VCO) se respeta. Si no (HAProxy), la estima Laya.
- **Revisión humana:** lo que Laya no tiene claro aparece en el panel derecho. Al confirmar, la etiqueta aplica a todos los logs de ese patrón, pasados y futuros. `GET /api/export/labels` exporta lo confirmado como dataset para afinar Laya.

## Números medidos (CPU de 4 núcleos, sin GPU)

| | |
|---|---|
| Ingesta sostenida | ~1.550 logs/s (400/s por fuente), cola de Laya en 0 |
| Laya por plantilla | ~350 ms solo, ~1 s en lote compitiendo con la ingesta |
| Zero-shot de Laya en 10 logs de prueba | 6/10 correctos, todos los errores con confianza < 0,35 |

Laya zero-shot sobre logs de red es regular, pero su confianza está bien calibrada: cuando se equivoca lo dice. Por eso se combina con reglas del fabricante y revisión humana. Con GPU baja a ~35 ms por plantilla.

## Arranque

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python scripts/download_model.py          # ~810 MB en models/laya
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Abrir http://localhost:8000. El simulador arranca solo (5 logs/s por fuente); el slider sube hasta 400/s por fuente y **Disparar incidente** simula una caída de enlace en Bogotá que se propaga (VCO → vManage → BGP en Juniper → 503 en HAProxy).

## Conectar equipos reales

| Fuente | Cómo enviar |
|---|---|
| HAProxy | syslog UDP `:5514` (`log <ip>:5514 local0` + `option httplog`) |
| Juniper | syslog UDP `:5515` (`set system syslog host <ip> port 5515 any any`) |
| vManage | webhook de alarmas a `POST /ingest/vmanage` (JSON) o syslog UDP `:5516` |
| VCO | eventos/webhook a `POST /ingest/vco` (JSON) o syslog UDP `:5517` |

`POST /ingest/{fuente}` acepta un objeto JSON, un arreglo, NDJSON o líneas syslog en texto. `scripts/send_sample.sh` manda un log de cada uno.

## API

- `GET /api/summary` estado, tasas, conteos, estado de Laya
- `GET /api/events?source=&category=&min_severity=&route=&q=&limit=`
- `GET /api/templates?route=review` patrones y sus etiquetas
- `POST /api/templates/{id}/label` `{category, severity, action_required}` etiqueta humana
- `GET /api/export/labels` dataset de etiquetas confirmadas
- `POST /api/simulator` `{running, rate}` · `POST /api/simulator/incident?seconds=45`
- `WS /ws` snapshot cada segundo

## Configuración (variables de entorno)

`LAYA_ENABLED` (1), `LAYA_DEVICE` (cpu/cuda), `LAYA_REVIEW_THRESHOLD` (0.55), `LAYA_BATCH` (8), `LOGOPS_DB` (data/logops.db), `LOGOPS_MAX_EVENTS` (200000), `SYSLOG_*_PORT`, `SIMULATOR_AUTOSTART` (1), `SIMULATOR_RATE` (5), `LOGOPS_ACCESS_KEY` (vacía = sin clave; úsala en cualquier URL pública).

Si Laya no carga, la plataforma sigue funcionando solo con reglas y manda a revisión lo desconocido.

## Estructura

```
app/parsers.py      parsers de VCO, vManage, HAProxy, Juniper
app/templating.py   enmascarado y huella de plantillas
app/rules.py        códigos conocidos por fabricante → categoría previa
app/classifier.py   preguntas a Laya, fusión con reglas, worker por lotes
app/pipeline.py     ingesta, buffer, escritura a SQLite, snapshot en vivo
app/simulator.py    tráfico realista + escenario de incidente
app/main.py         FastAPI: ingesta, API, WebSocket, dashboard
web/index.html      dashboard
tests/              pytest
```

## Siguientes pasos

- Afinar Laya con las etiquetas confirmadas (`/api/export/labels` + notebook de fine-tuning de Laya). Es donde más sube la precisión.
- Correlación de incidentes entre fuentes (misma sede/ventana de tiempo).
- Pasar de SQLite a ClickHouse/OpenSearch si el volumen pasa de ~5k logs/s sostenidos.
