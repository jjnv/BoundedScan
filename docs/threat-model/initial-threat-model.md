# Threat model 0.1

## Activos sensibles

- Scopes, aprobaciones y engagements.
- Inventario, endpoints, evidencias y findings.
- Sesiones locales y perfiles de credenciales.
- Informes tecnicos y ejecutivos.
- Configuracion del worker, plantillas e inteligencia cacheada.

## Fronteras de confianza

1. Navegador a API: cookies de sesión, CSRF, RBAC y CORS.
2. API a PostgreSQL/RabbitMQ/Redis: red de control y secretos de servicio.
3. Worker a objetivos: red `scan`, scope revalidado y presupuesto por campana.
4. Worker a procesos externos: argumentos sin shell, timeout, limite de salida y grupo cancelable.
5. API a Ollama/inteligencia: solo evidencia redacted; Internet es opcional.

## Controles implementados

- Denegacion por defecto fuera de scope y comprobacion antes de cada etapa.
- URL con esquema y puerto explicitos limitada exactamente a ese origen.
- `pentest_lab_aggressive` bloqueado en producción y sujeto a doble aprobación.
- Metodos permitidos `GET`, `HEAD` y `OPTIONS`; sin formularios ni cambios de estado.
- Allowlist local de templates Nuclei y tags peligrosos excluidos.
- Argon2id, sesiones opacas revocables, cookies `HttpOnly`/`SameSite=Lax` y CSRF.
- Credenciales AES-GCM limitadas al host exacto.
- Auditoria de acciones sensibles, evidencia redacted y correlation IDs.
- Redis para cancelacion, locks y rate limiting; PostgreSQL sigue siendo la fuente de verdad.
- Contenedores sin privilegios y red de laboratorio interna.

## Riesgos residuales

- Un scope CIDR demasiado amplio autoriza una superficie amplia; requiere revision humana.
- Los fingerprints y correlaciones CVE pueden ser imprecisos.
- Los templates aprobados pueden producir falsos positivos o generar carga no prevista.
- Informes y evidencias pueden revelar arquitectura interna.
- Una clave maestra debil compromete perfiles de credenciales almacenados.
- El modo demo borra datos operativos y nunca debe habilitarse en producción.
- Ollama puede generar una explicacion incorrecta; su salida no cambia estados ni ejecuta acciones.

## Aislamiento del objetivo vulnerable

- `demo-web` contiene vulnerabilidades deliberadas de XSS, CSRF, IDOR y exposición de rutas usando únicamente datos ficticios.
- El servicio solo forma parte de `compose.demo.yml`; no se incluye en una instalación normal.
- La publicación al host se realiza mediante `demo-preview` y queda ligada a `127.0.0.1`.
- El worker alcanza los objetivos por la red interna `scan`; PostgreSQL, RabbitMQ y Redis permanecen en la red de control.
- Las plantillas automáticas usan marcadores benignos y conservan la prohibición de formularios, payloads ejecutables y cambios de estado.
- El fixture no debe desplegarse en una red pública, compartida ni de producción.
- El análisis genérico de XSS usa un elemento HTML inerte; no ejecuta JavaScript ni carga recursos externos.
- El análisis CSRF solo inspecciona formularios y puede producir falsos positivos si la protección no está representada en el HTML.
- La comparación IDOR usa dos credenciales cifradas del mismo host sobre la misma URL; no enumera ni modifica identificadores y solo conserva hashes y metadatos de respuesta.

## Verificaciones obligatorias

- Tests de scope, origen exacto, CSRF, roles, deduplicación y bloqueo de producción.
- E2E login/demo/campana/timeline/reporting.
- Revision de la allowlist de Nuclei al actualizar templates.
- Rotacion de credenciales de infraestructura y de `BOUNDEDSCAN_MASTER_KEY` mediante procedimiento controlado.
- Revisión periódica de logs de auditoría y métricas de campañas fallidas/canceladas.
