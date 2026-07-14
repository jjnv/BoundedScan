# Vulnerable local lab

The `demo-web` service is a deterministic, deliberately vulnerable target used to demonstrate BoundedScan without scanning an external system. It contains only synthetic data and is exposed to the host through the loopback-only preview at `http://localhost:8089`.

Never deploy this service to a public or shared network. It is not part of the normal installation and is started only by combining `docker-compose.yml` with `compose.demo.yml`.

## Included scenarios

| Scenario | Local route | Deliberate weakness | Safe detector |
| --- | --- | --- | --- |
| Reflected XSS | `/search?q=...` | The query is inserted into the HTML result without contextual output encoding. | A benign `BOUNDEDSCAN_XSS_MARKER` is reflected; no script payload is executed by the scanner. |
| CSRF | `/profile` and `POST /profile/email` | The state-changing action relies on a demo session cookie but has no CSRF token and does not validate `Origin` or `Referer`. | The scanner only retrieves the form with `GET` and checks the deterministic lab marker. |
| IDOR | `/api/invoices/{id}` | Synthetic invoice objects are returned without authentication or object-level authorization. | A fixed fictitious invoice is requested with `GET`. |
| Exposure checks | `/debug`, `/.env`, `/.git/HEAD`, `/admin` | Debug and high-value routes are accessible without authentication. | Bounded `GET` or `HEAD` checks. |

The local Nuclei templates are allowlisted in `packages/scanner-adapters/template-policy.yml`. They preserve the platform-wide restriction to `GET`, `HEAD` and `OPTIONS`; form submission and state-changing requests remain disabled in the scanner.

## Start the lab

```powershell
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml up --build -d
```

Open `http://localhost:8089` to browse the fixture. The following checks use only the isolated local service and fictitious values.

Reflected HTML marker:

```powershell
curl.exe "http://localhost:8089/search?q=%3Cstrong%3EBOUNDEDSCAN_XSS_TEST%3C%2Fstrong%3E"
```

CSRF demonstration against the fictitious profile:

```powershell
New-Item -ItemType Directory -Force tmp | Out-Null
curl.exe -sS -c tmp/demo-cookies.txt http://localhost:8089/profile -o NUL
curl.exe -sS -b tmp/demo-cookies.txt -H "Origin: http://attacker.invalid" -d "email=changed@example.test" http://localhost:8089/profile/email
```

Unauthenticated synthetic object:

```powershell
curl.exe http://localhost:8089/api/invoices/1001
```

Stop the lab without deleting its persistent volumes:

```powershell
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml down
```

## Safety contract

- All identities, invoices, email addresses and secrets are fictitious.
- Host publication is restricted to `127.0.0.1` by `compose.demo.yml`.
- The worker reaches the fixture through the internal `scan` network.
- The production API and dashboard do not inherit these vulnerable routes.
- Automated scanning never submits the CSRF form or executes an XSS payload.
- Resetting the demo restores deterministic application data used by the platform; restarting `demo-web` restores its in-memory fictitious profile.

## Resumen en español

`demo-web` es un objetivo local deliberadamente vulnerable que permite enseñar XSS reflejado, CSRF, IDOR y exposiciones web sin analizar infraestructura externa. Solo contiene datos ficticios, se publica en loopback y las detecciones automáticas utilizan marcadores benignos mediante `GET`, `HEAD` u `OPTIONS`. La plataforma no ejecuta JavaScript, no envía formularios y no realiza cambios de estado durante un escaneo.
