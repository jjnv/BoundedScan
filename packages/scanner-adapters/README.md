# Scanner adapters

Adaptadores autorizados para `subfinder`, `httpx`, `katana` y `nuclei`.

Reglas:

- Ningún adapter debe ejecutarse sin scope validado por el control plane.
- Toda salida debe normalizarse y conservar fuente, confianza y evidencia.
- Los adapters deben soportar timeout, rate limit y cancelación.
- No se aceptan payloads ofensivos ni pruebas intrusivas fuera de políticas aprobadas.

El worker ejecuta binarios sin shell y aplica límites de tiempo y salida. Nuclei
solo recibe las plantillas locales de `nuclei-templates/`; la política de
métodos y etiquetas permitidas se mantiene en `template-policy.yml`.

Las plantillas de XSS, CSRF e IDOR incluidas para `demo-web` utilizan marcadores
benignos y datos ficticios. No ejecutan JavaScript ni envían formularios: la
demostración de la acción CSRF es manual y se limita al laboratorio local.

Si los binarios no están instalados, las campañas usan los validadores nativos
de Python. Ese fallback es reproducible y cubre el laboratorio de demostración.
