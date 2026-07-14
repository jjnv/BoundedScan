# deepseek-r1:8b local profile

Modelo local detectado:

- Nombre Ollama: `deepseek-r1:8b`
- Arquitectura: `qwen3`
- Parametros: `8.2B`
- Cuantizacion: `Q4_K_M`
- Tamano local aproximado: `5.2 GB`
- Licencia reportada por `ollama show`: MIT License

Este repositorio no versiona el blob de pesos por defecto. El blob local pesa mas
de 5 GB y debe gestionarse con Ollama, Git LFS o un registro de artefactos, no con
Git normal.

Este perfil queda disponible como alternativa de razonamiento. Para explicaciones
interactivas, el modelo por defecto es `llama3.2:3b`, que es mas ligero y responde
directamente sin exponer razonamiento interno.

Para usar este modelo en la API:

```text
BOUNDEDSCAN_OLLAMA_BASE_URL=http://localhost:11434
BOUNDEDSCAN_OLLAMA_MODEL=deepseek-r1:8b
```

Comprobacion local:

```powershell
ollama list
ollama show deepseek-r1:8b
```
