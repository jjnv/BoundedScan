# llama3.2:3b local profile

Modelo local predeterminado para las explicaciones de hallazgos:

- Nombre Ollama: `llama3.2:3b`
- Arquitectura: `llama`
- Parámetros: `3.2B`
- Cuantización: `Q4_K_M`
- Tamaño local aproximado: `2.0 GB`
- Capacidades: generación de texto y herramientas

Se eligió para el botón **Analizar con Ollama** porque responde directamente a
prompts defensivos y requiere bastante menos memoria que `gemma3:27b`.

El repositorio no versiona sus blobs de pesos: se gestionan mediante Ollama, Git
LFS o un registro de artefactos, nunca con Git normal.

Configuración de la API:

```text
BOUNDEDSCAN_OLLAMA_BASE_URL=http://localhost:11434
BOUNDEDSCAN_OLLAMA_MODEL=llama3.2:3b
BOUNDEDSCAN_OLLAMA_TIMEOUT_SECONDS=240
```

Comprobación local:

```powershell
ollama list
ollama show llama3.2:3b
```
