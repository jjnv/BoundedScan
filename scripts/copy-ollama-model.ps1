param(
  [string]$Model = "llama3.2:3b",
  [string]$Destination = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
$destinationPath = Join-Path $repoRoot $Destination
$resolvedDestinationParent = Resolve-Path -LiteralPath (Split-Path -Parent $destinationPath) -ErrorAction SilentlyContinue
if (-not $resolvedDestinationParent) {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destinationPath) | Out-Null
  $resolvedDestinationParent = Resolve-Path -LiteralPath (Split-Path -Parent $destinationPath)
}
if (-not $resolvedDestinationParent.Path.StartsWith($repoRoot.Path)) {
  throw "Destination must stay inside repository."
}

$supported = @{
  "llama3.2:3b" = @{
    Manifest = ".ollama/models/manifests/registry.ollama.ai/library/llama3.2/3b"
    Destination = "models/ollama/llama3-2-3b/local-blobs"
  }
  "deepseek-r1:8b" = @{
    Manifest = ".ollama/models/manifests/registry.ollama.ai/library/deepseek-r1/8b"
    Destination = "models/ollama/deepseek-r1-8b/local-blobs"
  }
  "gemma3:27b" = @{
    Manifest = ".ollama/models/manifests/registry.ollama.ai/library/gemma3/27b"
    Destination = "models/ollama/gemma3-27b/local-blobs"
  }
}
if (-not $supported.ContainsKey($Model)) {
  throw "Unsupported model: $Model"
}
if ($Destination -eq "") {
  $Destination = $supported[$Model].Destination
}
$manifestPath = Join-Path $env:USERPROFILE $supported[$Model].Manifest
if (-not (Test-Path -LiteralPath $manifestPath)) {
  throw "Ollama manifest not found: $manifestPath"
}

New-Item -ItemType Directory -Force -Path $destinationPath | Out-Null
Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $destinationPath "manifest.json") -Force

Write-Host "Copied only the Ollama manifest to $destinationPath"
Write-Host "Model blobs stay in Ollama storage. Use scripts/bootstrap.ps1 to install a model for a local clone."
