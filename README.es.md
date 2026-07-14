# BoundedScan

**Plataforma web open source y autoalojada de Attack Surface Management para equipos de seguridad pequeños.**

[English](README.md) · [Política de seguridad](SECURITY.md) · [Contribuir](CONTRIBUTING.md) · [Roadmap](ROADMAP.md)

> **Estado de la release:** `v0.1.0` para portfolio. BoundedScan es funcional y reproducible, pero no ha pasado una auditoría de seguridad independiente ni se presenta como un producto empresarial listo para producción.

BoundedScan reúne scopes autorizados, inventario persistente, campañas no destructivas acotadas, hallazgos deduplicados, inteligencia CVE e informes basados en evidencia. El proyecto muestra una arquitectura de seguridad defensiva en la que la autorización y los límites operativos forman parte visible del flujo.

Utiliza la plataforma únicamente sobre sistemas propios o con autorización explícita.

## Recorrido visual

![Resumen de riesgo y cobertura](docs/assets/dashboard-overview.png)

| Ejecución de campaña | Investigación de hallazgo |
| --- | --- |
| ![Timeline de campaña](docs/assets/campaign-timeline.png) | ![Panel de evidencia](docs/assets/finding-investigation.png) |

| Informes basados en evidencia | Controles de validación autorizada |
| --- | --- |
| ![Generación de informes y evidencias descargables](docs/assets/report-library.png) | ![Reglas de engagement y validación autorizada](docs/assets/authorized-validation.png) |

Las capturas se generan desde el laboratorio local determinista y pueden reproducirse con la prueba Playwright opcional:

```powershell
cd apps/dashboard
$env:BOUNDEDSCAN_CAPTURE_SCREENSHOTS = "1"
pnpm run test:e2e
```

## Funcionalidad implementada

- Scopes aprobados y validación de origen exacto antes de cada etapa.
- Persistencia PostgreSQL y migraciones Alembic; SQLite aislado para desarrollo y pruebas.
- Usuarios locales con roles, Argon2id, sesiones opacas revocables y protección CSRF.
- Celery/RabbitMQ, coordinación Redis, cancelación, programación, límites de tasa y presupuestos.
- Pipeline acotado de discovery, probing, crawl same-origin, plantillas aprobadas, normalización, inteligencia e informes.
- Canarios genéricos de reflexión HTML, revisión pasiva de formularios CSRF y comparación opcional de autorización entre dos identidades sin enumerar identificadores.
- Adaptadores fijados de Subfinder, Httpx, Katana y Nuclei, con fallbacks Python no destructivos y explícitos.
- Deduplicación, historial de ocurrencias, estados, comentarios y resolución tras dos reescaneos limpios.
- Credenciales AES-GCM limitadas a un host aprobado y revocación explícita.
- Enriquecimiento opcional NVD/CVSS, FIRST EPSS y CISA KEV, además de explicaciones locales con Ollama.
- Informes HTML, PDF y JSON, exportación CSV, auditoría, métricas y endpoints de salud.

## Demo reproducible

Requisito: Docker con Docker Compose v2.

```powershell
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml up --build
```

Abre [http://localhost:5173](http://localhost:5173) e inicia sesión:

```text
Correo:     demo@boundedscan.local
Contraseña: boundedscan-demo-2026!
```

Pulsa **Preparar demo**, abre la campaña guiada y ejecútala. El laboratorio solo utiliza el fixture `demo-web` y OWASP Juice Shop dentro de la red aislada; la inteligencia utiliza datos offline. El fixture determinista contiene escenarios documentados de XSS, CSRF e IDOR, pero la detección automática continúa limitada a comprobaciones sin cambios de estado. Consulta la [guía del laboratorio vulnerable](docs/runbooks/vulnerable-lab.md).

Para detenerlo sin borrar volúmenes:

```powershell
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml down
```

## Instalación normal

Para una instalacion completa, incluida Ollama local:

```powershell
.\scripts\bootstrap.ps1
```

El script crea `.env` con secretos unicos, inicia el perfil opcional `ai` y descarga
`llama3.2:3b` en un volumen Docker persistente. Los pesos no se suben a Git. El
[runbook local](docs/runbooks/local-development.md) explica otros modelos y el modo
sin IA.

Para una instalacion manual:

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Sustituye todas las contraseñas de ejemplo, define `BOUNDEDSCAN_MASTER_KEY` y configura el origen exacto del dashboard. En despliegues HTTPS activa `BOUNDEDSCAN_COOKIE_SECURE=true`. La API rechaza el arranque autenticado fuera de demo si detecta secretos de ejemplo.

```powershell
docker compose --env-file .env up --build -d
docker compose ps
```

La instalación admite una sola organización. No hay registro público, multi-tenancy ni servicio cloud gestionado.

## Arquitectura y desarrollo

La arquitectura y los comandos de desarrollo son equivalentes a los descritos en el [README principal](README.md). Para operar el proyecto consulta el [runbook local](docs/runbooks/local-development.md), la guía de [comprobaciones web genéricas](docs/runbooks/generic-web-checks.md) y el [modelo de amenazas](docs/threat-model/initial-threat-model.md).

Comprobaciones mínimas antes de proponer cambios:

```powershell
cd apps/api
python -m ruff check app tests
python -m pytest --cov=app --cov-report=term-missing

cd ../dashboard
pnpm install --frozen-lockfile
pnpm run build
pnpm run test:e2e

cd ../..
python scripts/check_utf8.py
docker compose --env-file .env.example config --quiet
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml config --quiet
```

## Límites de seguridad

No se implementan explotación, reverse shells, ataques de credenciales, bypass de autenticación, persistencia, evasión, movimiento lateral, exfiltración ni payloads destructivos. Las peticiones web se restringen a `GET`, `HEAD` y `OPTIONS`, y el perfil de laboratorio agresivo está siempre bloqueado en producción.

La plataforma puede generar tráfico y falsos positivos. Un fingerprint o una ruta expuesta constituyen evidencia para revisar, no una vulnerabilidad confirmada automáticamente. La responsabilidad sobre autorización, scope, límites y validación manual sigue correspondiendo al operador.

## Licencia

Copyright 2026 Juan José Navarro Villegas. Publicado bajo [Apache License 2.0](LICENSE).
