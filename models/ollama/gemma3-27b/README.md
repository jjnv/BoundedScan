# gemma3:27b local profile

Modelo local opcional de mayor capacidad para explicaciones defensivas:

- Nombre Ollama: `gemma3:27b`
- Tamano local aproximado: `17 GB`
- Uso recomendado: explicaciones mas detalladas cuando se acepta mayor latencia.

Este repositorio no versiona el blob de pesos por defecto. El blob local pesa mas
de 17 GB y debe gestionarse con Ollama, Git LFS o un registro de artefactos, no
con Git normal.

La API usa `llama3.2:3b` por defecto. Para seleccionar este modelo de 27B de forma
explícita:

```text
BOUNDEDSCAN_OLLAMA_BASE_URL=http://localhost:11434
BOUNDEDSCAN_OLLAMA_MODEL=gemma3:27b
BOUNDEDSCAN_OLLAMA_TIMEOUT_SECONDS=240
```
