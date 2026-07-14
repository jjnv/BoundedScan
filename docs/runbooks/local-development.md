# Operación local

## Requisitos

- Docker Desktop con Docker Compose v2.
- Python 3.12 para ejecutar la API fuera de contenedor.
- Node.js 22 y pnpm para ejecutar el dashboard fuera de contenedor.

## Demo aislada

```powershell
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml up --build
```

Abre `http://localhost:5173` e inicia sesión con:

```text
demo@boundedscan.local
boundedscan-demo-2026!
```

Selecciona **Preparar demo**, abre **Campañas**, elige la campaña guiada y pulsa **Ejecutar**. El timeline debe avanzar por ocho etapas y terminar en `completed`. El fixture determinista queda en `http://localhost:8089`; Juice Shop, en `http://localhost:3000`.

La acción **Preparar demo** borra y recrea datos operativos de laboratorio. No debe habilitarse en una instalación normal.

## Instalación persistente

La forma recomendada para un clon nuevo, incluida la IA local, es:

```powershell
.\scripts\bootstrap.ps1
```

El script crea `.env` con secretos unicos, inicia el perfil `ai` y descarga
`llama3.2:3b` en el volumen persistente `ollama-data`. La primera ejecucion
requiere red y descarga aproximadamente 2 GB; los pesos nunca se guardan en Git.
Para elegir otro modelo, ejecuta `.\scripts\bootstrap.ps1 -Model "modelo:tag"`.

El procedimiento manual queda disponible para instalaciones sin IA o para equipos
que ya gestionan un servidor Ollama externo:

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Edita `.env` antes de arrancar:

- Cambia `POSTGRES_PASSWORD` y `RABBITMQ_DEFAULT_PASS`.
- Define `BOUNDEDSCAN_BOOTSTRAP_ADMIN_PASSWORD` con una clave fuerte.
- Sustituye `BOUNDEDSCAN_MASTER_KEY` por el secreto aleatorio generado.
- Revisa `BOUNDEDSCAN_ALLOWED_ORIGINS` y la URL de Ollama.
- Mantén `BOUNDEDSCAN_DEMO_MODE=false`.
- En despliegues HTTPS, define `BOUNDEDSCAN_COOKIE_SECURE=true`.

```powershell
docker compose --env-file .env up --build -d
docker compose ps
```

Comprobaciones:

```powershell
Invoke-RestMethod http://localhost:8000/health/live
Invoke-RestMethod http://localhost:8000/health/ready
Invoke-WebRequest http://localhost:8000/metrics
```

## Migraciones

La imagen API ejecuta `alembic upgrade head` antes de Uvicorn. Para aplicarlas manualmente:

```powershell
cd apps/api
$env:BOUNDEDSCAN_DATABASE_URL = "postgresql+psycopg://boundedscan:password@localhost:5432/boundedscan"
python -m alembic -c alembic.ini upgrade head
python -m alembic -c alembic.ini current
```

## Ejecución sin Docker

API con SQLite, tareas en proceso e inteligencia offline:

```powershell
cd apps/api
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
$env:BOUNDEDSCAN_DATABASE_URL = "sqlite:///./data/boundedscan-local.db"
$env:BOUNDEDSCAN_AUTH_ENABLED = "false"
$env:BOUNDEDSCAN_TASK_ALWAYS_EAGER = "true"
$env:BOUNDEDSCAN_INTEL_OFFLINE = "true"
python -m alembic -c alembic.ini upgrade head
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Dashboard, en otra terminal:

```powershell
cd apps/dashboard
pnpm install --frozen-lockfile
$env:VITE_API_BASE_URL = "http://127.0.0.1:8000"
pnpm exec vite --host 127.0.0.1 --port 5173
```

El modo `BOUNDEDSCAN_TASK_ALWAYS_EAGER=true` conserva semantica asincrona usando un thread local. Para validar la topologia distribuida, usa Compose con RabbitMQ, Redis y el worker Celery.

## Pruebas

```powershell
cd apps/api
python -m ruff check app tests
python -m pytest -q
```

```powershell
cd apps/dashboard
pnpm run build
pnpm exec playwright install chromium
pnpm run test:e2e
```

```powershell
docker compose --env-file .env.example config --quiet
docker compose --env-file .env.example --profile ai config --quiet
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml config --quiet
```

## Cancelación y kill switch

- `POST /api/v1/campaigns/{id}/cancel` marca la campaña y publica la cancelación en Redis.
- El worker comprueba cancelación, scope y presupuesto antes de cada etapa.
- Los procesos externos se lanzan sin shell y en su propio grupo; la cancelacion termina el grupo completo.
- Un engagement con kill switch activo no puede ejecutar `pentest_lab_aggressive`.
- Produccion bloquea siempre ese perfil.

## Diagnostico

```powershell
docker compose ps
docker compose logs --tail 100 api worker scheduler
docker compose exec api python -m alembic -c alembic.ini current
```

Si readiness falla, comprueba PostgreSQL antes de reiniciar la API. Si una campana queda en cola, revisa RabbitMQ, Redis y el worker. La ausencia de Subfinder, Httpx, Katana o Nuclei se registra en el timeline y activa el fallback nativo; no debe dejar la campana bloqueada.
