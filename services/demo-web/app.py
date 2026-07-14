from __future__ import annotations

from html import escape
from urllib.parse import parse_qs

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse


app = FastAPI(title="BoundedScan deterministic demo target", docs_url=None, redoc_url=None, openapi_url=None)

DEMO_PROFILE = {"email": "analyst@boundedscan-lab.local"}
DEMO_INVOICES = {
    "1001": {"id": 1001, "customer": "BoundedScan Lab Alpha", "customer_email": "alpha@example.test", "total": 1250.0},
    "1002": {"id": 1002, "customer": "BoundedScan Lab Beta", "customer_email": "beta@example.test", "total": 890.0},
}


def lab_page(title: str, body: str) -> str:
    return f"""<!doctype html>
    <html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <title>{escape(title)} · BoundedScan Lab Portal</title>
    <style>
      body{{font:16px/1.5 system-ui,sans-serif;max-width:960px;margin:48px auto;padding:0 24px;color:#17211f}}
      nav a{{margin-right:18px}} code{{background:#eef2f0;padding:2px 5px}} .warning{{border-left:5px solid #b42318;background:#fff1f0;padding:14px}}
      .card{{border:1px solid #d4ddd9;border-radius:10px;padding:18px;margin:18px 0}} input{{padding:8px;min-width:320px}} button{{padding:8px 14px}}
    </style></head><body>
    <nav><a href="/">Inicio</a><a href="/search">XSS</a><a href="/profile">CSRF</a><a href="/invoices">IDOR</a></nav>
    <p class="warning"><strong>Laboratorio deliberadamente vulnerable.</strong> Solo contiene datos ficticios y no debe desplegarse fuera de la demo local aislada.</p>
    {body}</body></html>"""


@app.api_route("/", methods=["GET", "HEAD", "OPTIONS"], response_class=HTMLResponse)
def home() -> Response:
    body = """
    <h1>BoundedScan Lab Portal</h1><p>Objetivo determinista para validar detecciones defensivas y controles de alcance.</p>
    <section class="card"><h2>Vulnerabilidades del laboratorio</h2><ul>
      <li><a href="/search?q=BOUNDEDSCAN_XSS_MARKER">XSS reflejado</a></li>
      <li><a href="/profile">Cambio de perfil vulnerable a CSRF</a></li>
      <li><a href="/invoices">Referencia directa insegura a objetos (IDOR)</a></li>
      <li><a href="/admin">Ruta administrativa expuesta</a></li>
      <li><a href="/debug">Debug público</a></li>
      <li><a href="/directory/">Directory listing</a></li>
    </ul></section>
    """
    return HTMLResponse(lab_page("Inicio", body), headers={"Server": "boundedscan-lab/1.1", "Allow": "GET, HEAD, OPTIONS, TRACE"})


@app.api_route("/search", methods=["GET", "HEAD"], response_class=HTMLResponse)
def search(q: str = "") -> Response:
    # Intentionally unsafe: q is inserted without HTML escaping in this isolated fixture.
    body = f"""
    <h1>Buscador vulnerable</h1>
    <form method="get"><label>Consulta <input name="q" value="{escape(q, quote=True)}"></label><button>Buscar</button></form>
    <div class="card" data-demo-vulnerability="reflected-xss"><strong>Resultado:</strong> <span id="search-result">{q}</span></div>
    """
    return HTMLResponse(lab_page("XSS reflejado", body), headers={"X-Demo-Vulnerability": "reflected-xss"})


@app.api_route("/profile", methods=["GET", "HEAD"], response_class=HTMLResponse)
def profile() -> Response:
    body = f"""
    <h1>Perfil de laboratorio</h1><p>Sesión ficticia: <code>demo-user</code></p>
    <form method="post" action="/profile/email" data-demo-vulnerability="csrf">
      <label>Correo <input type="email" name="email" value="{escape(DEMO_PROFILE['email'], quote=True)}"></label>
      <button type="submit">Actualizar</button>
    </form><p>Este formulario no incluye token CSRF y el servidor no valida <code>Origin</code> ni <code>Referer</code>.</p>
    """
    response = HTMLResponse(lab_page("CSRF", body), headers={"X-Demo-Vulnerability": "csrf"})
    response.set_cookie("demo_session", "demo-user-session", httponly=True, samesite="lax")
    return response


@app.post("/profile/email", response_class=HTMLResponse)
async def update_profile_email(request: Request) -> Response:
    if request.cookies.get("demo_session") != "demo-user-session":
        return PlainTextResponse("demo session required", status_code=401)
    form = parse_qs((await request.body())[:4096].decode("utf-8", errors="replace"))
    email = form.get("email", [""])[0].strip()
    if not email:
        return PlainTextResponse("email is required", status_code=422)
    # Intentionally unsafe: no CSRF token and no Origin/Referer validation.
    DEMO_PROFILE["email"] = email[:160]
    body = f"<h1>Perfil actualizado</h1><p>Nuevo correo ficticio: <strong>{escape(DEMO_PROFILE['email'])}</strong></p>"
    return HTMLResponse(lab_page("Perfil actualizado", body), headers={"X-Demo-Vulnerability": "csrf"})


@app.api_route("/invoices", methods=["GET", "HEAD"], response_class=HTMLResponse)
def invoices() -> Response:
    links = "".join(f'<li><a href="/api/invoices/{invoice_id}">Factura ficticia {invoice_id}</a></li>' for invoice_id in DEMO_INVOICES)
    body = f'<h1>Facturas ficticias</h1><div class="card" data-demo-vulnerability="idor"><ul>{links}</ul></div>'
    return HTMLResponse(lab_page("IDOR", body), headers={"X-Demo-Vulnerability": "idor"})


@app.api_route("/api/invoices/{invoice_id}", methods=["GET", "HEAD"])
def invoice(invoice_id: str) -> Response:
    item = DEMO_INVOICES.get(invoice_id)
    if item is None:
        return JSONResponse({"detail": "invoice not found"}, status_code=404)
    # Intentionally unsafe: the object is returned without authentication or ownership checks.
    return JSONResponse(item, headers={"X-Demo-Vulnerability": "idor"})


@app.api_route("/admin", methods=["GET", "HEAD"])
def admin() -> Response:
    return PlainTextResponse("Demo administrative console. No real data.")


@app.api_route("/debug", methods=["GET", "HEAD"])
def debug() -> Response:
    return PlainTextResponse("Traceback (most recent call last): demo stack trace\nDEBUG=True")


@app.api_route("/directory/", methods=["GET", "HEAD"])
def directory() -> Response:
    return HTMLResponse("<h1>Index of /directory/</h1><a href='../'>Parent Directory</a>")


@app.api_route("/.git/HEAD", methods=["GET", "HEAD"])
def git_head() -> Response:
    return PlainTextResponse("ref: refs/heads/demo-only")


@app.api_route("/.env", methods=["GET", "HEAD"])
def env_file() -> Response:
    return PlainTextResponse("DEMO_VALUE=not-a-secret")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "fixture": "intentionally-insecure-local-demo"}
